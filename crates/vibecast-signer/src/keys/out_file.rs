//! A file to write, addressed through a handle of its directory.
//!
//! On Unix, `OutFile` resolves the path one component at a time through directory handles,
//! so another user cannot redirect the write with a symlink, not even between the check and
//! the write. It follows a symlink only if no other user could have placed it or changed
//! the way to it. Elsewhere, it uses the path as given.

use std::io;

#[cfg(not(unix))]
pub(super) use fallback::OutFile;
#[cfg(unix)]
pub(super) use unix::{is_own, OutFile};

#[cfg(unix)]
mod unix {
    use std::ffi::{OsStr, OsString};
    use std::fs::{File, Metadata};
    use std::os::fd::OwnedFd;
    use std::os::unix::ffi::OsStrExt;
    use std::path::{Component, Path, PathBuf};

    use rustix::fs::{self as at, AtFlags, FileType, Mode, OFlags};
    use rustix::io::Errno;

    use super::io;

    /// Flags for a handle that is only used to look up entries. On Linux, `PATH` needs no
    /// read permission on the directory; elsewhere `RDONLY` does.
    #[cfg(target_os = "linux")]
    const LOOKUP: OFlags = OFlags::PATH;
    #[cfg(not(target_os = "linux"))]
    const LOOKUP: OFlags = OFlags::RDONLY;

    struct Dir {
        handle: OwnedFd,
        /// Contains no symlinks. Only for messages.
        path: PathBuf,
        /// The first directory on the way here that another user may change.
        shared: Option<PathBuf>,
    }

    impl Dir {
        fn new(handle: OwnedFd, path: PathBuf, parent: Option<&Dir>) -> io::Result<Self> {
            let shared = match parent.and_then(|dir| dir.shared.clone()) {
                Some(shared) => Some(shared),
                None => {
                    let stat = at::fstat(&handle)?;
                    let mode = Mode::from_raw_mode(stat.st_mode);
                    // Others cannot change this user's entries in a sticky directory.
                    let is_shared =
                        mode.intersects(Mode::WGRP | Mode::WOTH) && !mode.contains(Mode::SVTX);
                    (is_shared || !is_own(stat.st_uid)).then(|| path.clone())
                }
            };
            Ok(Self {
                handle,
                path,
                shared,
            })
        }

        /// Open a subdirectory, which must not be a symlink.
        fn open_dir(&self, name: &OsStr) -> io::Result<Self> {
            let flags = LOOKUP | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
            let handle = at::openat(&self.handle, name, flags, Mode::empty())?;
            Self::new(handle, self.path.join(name), Some(self))
        }

        /// A handle that can list and sync the directory; on Linux, `handle` cannot.
        fn open_readable(&self) -> io::Result<OwnedFd> {
            let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC;
            Ok(at::openat(&self.handle, ".", flags, Mode::empty())?)
        }

        /// Where the entry `name` points if it is a symlink. One that another user may
        /// have placed is an error.
        fn read_link(&self, name: &OsStr) -> io::Result<Option<PathBuf>> {
            let stat = match at::statat(&self.handle, name, AtFlags::SYMLINK_NOFOLLOW) {
                Ok(stat) => stat,
                Err(Errno::NOENT) => return Ok(None),
                Err(err) => return Err(err.into()),
            };
            if FileType::from_raw_mode(stat.st_mode) != FileType::Symlink {
                return Ok(None);
            }
            let link = self.path.join(name);
            let shared = match &self.shared {
                Some(dir) => Some(dir),
                None => (!is_own(stat.st_uid)).then_some(&link),
            };
            if let Some(shared) = shared {
                return Err(io::Error::other(format!(
                    "refusing to follow the symlink {}, because {} is writable by group or \
                     others, or owned by neither root nor the signer's user",
                    link.display(),
                    shared.display()
                )));
            }
            // Read only now: no other user can replace a link that passed the check.
            let target = at::readlinkat(&self.handle, name, Vec::new())?;
            Ok(Some(PathBuf::from(OsStr::from_bytes(target.as_bytes()))))
        }
    }

    /// Whether `uid` is root or the signer's user.
    pub(in crate::keys) fn is_own(uid: u32) -> bool {
        uid == 0 || uid == rustix::process::geteuid().as_raw()
    }

    pub(in crate::keys) struct OutFile {
        dir: Dir,
        name: OsString,
    }

    impl OutFile {
        /// Resolve `path`, which need not exist. When `dir_mode` is `Some(mode)`, create
        /// missing intermediate directories with `mode`; when `None`, return
        /// `io::ErrorKind::NotFound` instead. A symlink at `path` itself is only followed
        /// if `follow` is set.
        pub(in crate::keys) fn open(
            path: &Path,
            follow: bool,
            dir_mode: Option<u32>,
        ) -> io::Result<Self> {
            let absolute = std::path::absolute(path)?;
            let mut todo = Vec::new();
            push_components(&mut todo, &absolute);
            let mut links = 0;
            // The open directories from the root to the current one.
            let mut dirs: Vec<Dir> = Vec::new();
            while let Some(name) = todo.pop() {
                let Some(dir) = dirs.last().filter(|_| name != "/") else {
                    let flags = LOOKUP | OFlags::DIRECTORY | OFlags::CLOEXEC;
                    let root = at::open("/", flags, Mode::empty())?;
                    dirs = vec![Dir::new(root, "/".into(), None)?];
                    continue;
                };
                if name == ".." {
                    if dirs.len() > 1 {
                        dirs.pop();
                    }
                    continue;
                }
                if todo.is_empty() && !follow {
                    let dir = dirs.pop().expect("the current directory is open");
                    return Ok(Self { dir, name });
                }
                if let Some(target) = dir.read_link(&name)? {
                    links += 1;
                    // The limit of Linux.
                    if links > 40 {
                        return Err(io::Error::other("too many levels of symbolic links"));
                    }
                    push_components(&mut todo, &target);
                    continue;
                }
                if todo.is_empty() {
                    let dir = dirs.pop().expect("the current directory is open");
                    return Ok(Self { dir, name });
                }
                let next = match dir.open_dir(&name) {
                    Err(err) if err.kind() == io::ErrorKind::NotFound => {
                        let Some(dir_mode) = dir_mode else {
                            return Err(err);
                        };
                        match at::mkdirat(&dir.handle, &name, Mode::from_raw_mode(dir_mode as _)) {
                            Ok(()) | Err(Errno::EXIST) => dir.open_dir(&name),
                            Err(err) => Err(err.into()),
                        }
                    }
                    res => res,
                }?;
                dirs.push(next);
            }
            Err(io::Error::other("the path does not name a file"))
        }

        pub(in crate::keys) fn name(&self) -> &OsStr {
            &self.name
        }

        /// Open the file for reading, or `None` if there is no file.
        pub(in crate::keys) fn open_existing(&self) -> io::Result<Option<File>> {
            let file = match self.open_entry(&self.name) {
                Ok(file) => file,
                Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
                Err(err) => return Err(err),
            };
            if !file.metadata()?.is_file() {
                return Err(io::Error::other("it is not a regular file"));
            }
            Ok(Some(file))
        }

        /// Open the entry `name` of the directory. `NONBLOCK`, because opening a named
        /// pipe would wait for a writer otherwise.
        fn open_entry(&self, name: &OsStr) -> io::Result<File> {
            let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC;
            let handle = at::openat(&self.dir.handle, name, flags, Mode::empty())?;
            Ok(File::from(handle))
        }

        /// Create the file `name`, which must not exist, in the same directory.
        pub(in crate::keys) fn create_new(&self, name: &OsStr, mode: u32) -> io::Result<File> {
            let flags =
                OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC;
            let mode = Mode::from_raw_mode(mode as _);
            let handle = at::openat(&self.dir.handle, name, flags, mode)?;
            Ok(File::from(handle))
        }

        /// The names in the same directory.
        pub(in crate::keys) fn sibling_names(&self) -> io::Result<Vec<OsString>> {
            let mut names = Vec::new();
            for entry in at::Dir::new(self.dir.open_readable()?)? {
                names.push(OsStr::from_bytes(entry?.file_name().to_bytes()).to_owned());
            }
            Ok(names)
        }

        pub(in crate::keys) fn sibling_metadata(&self, name: &OsStr) -> io::Result<Metadata> {
            self.open_entry(name)?.metadata()
        }

        pub(in crate::keys) fn remove_sibling(&self, name: &OsStr) -> io::Result<()> {
            Ok(at::unlinkat(&self.dir.handle, name, AtFlags::empty())?)
        }

        /// Rename the file `name` in the same directory to this file, replacing it.
        pub(in crate::keys) fn replace_with(&self, name: &OsStr) -> io::Result<()> {
            let dir = &self.dir.handle;
            Ok(at::renameat(dir, name, dir, &self.name)?)
        }

        /// Hard-link the file `name` in the same directory to this file, which must not
        /// exist.
        pub(in crate::keys) fn link_to(&self, name: &OsStr) -> io::Result<()> {
            let dir = &self.dir.handle;
            Ok(at::linkat(dir, name, dir, &self.name, AtFlags::empty())?)
        }

        pub(in crate::keys) fn sync_dir(&self) -> io::Result<()> {
            File::from(self.dir.open_readable()?).sync_all()
        }
    }

    /// Push the components of `path` so that the first one is popped first.
    fn push_components(todo: &mut Vec<OsString>, path: &Path) {
        let names = path.components().rev();
        todo.extend(
            names
                .filter(|part| *part != Component::CurDir)
                .map(|part| part.as_os_str().to_owned()),
        );
    }
}

#[cfg(not(unix))]
mod fallback {
    use std::ffi::{OsStr, OsString};
    use std::fs::{self, File, Metadata};
    use std::path::{Path, PathBuf};

    use super::io;

    pub(in crate::keys) struct OutFile {
        path: PathBuf,
        name: OsString,
    }

    impl OutFile {
        /// Create the missing directories of `path` when `dir_mode` is `Some`.
        pub(in crate::keys) fn open(
            path: &Path,
            _follow: bool,
            dir_mode: Option<u32>,
        ) -> io::Result<Self> {
            let path = std::path::absolute(path)?;
            let (Some(dir), Some(name)) = (path.parent(), path.file_name()) else {
                return Err(io::Error::other("the path does not name a file"));
            };
            if dir_mode.is_some() {
                fs::create_dir_all(dir)?;
            } else if !dir.exists() {
                return Err(io::Error::from(io::ErrorKind::NotFound));
            }
            let name = name.to_owned();
            Ok(Self { path, name })
        }

        pub(in crate::keys) fn name(&self) -> &OsStr {
            &self.name
        }

        pub(in crate::keys) fn open_existing(&self) -> io::Result<Option<File>> {
            match File::open(&self.path) {
                Ok(file) => Ok(Some(file)),
                Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(None),
                Err(err) => Err(err),
            }
        }

        pub(in crate::keys) fn create_new(&self, name: &OsStr, _mode: u32) -> io::Result<File> {
            File::create_new(self.path.with_file_name(name))
        }

        pub(in crate::keys) fn sibling_names(&self) -> io::Result<Vec<OsString>> {
            let entries = fs::read_dir(self.path.with_file_name(""))?;
            entries.map(|entry| Ok(entry?.file_name())).collect()
        }

        pub(in crate::keys) fn sibling_metadata(&self, name: &OsStr) -> io::Result<Metadata> {
            fs::symlink_metadata(self.path.with_file_name(name))
        }

        pub(in crate::keys) fn remove_sibling(&self, name: &OsStr) -> io::Result<()> {
            fs::remove_file(self.path.with_file_name(name))
        }

        pub(in crate::keys) fn replace_with(&self, name: &OsStr) -> io::Result<()> {
            fs::rename(self.path.with_file_name(name), &self.path)
        }

        pub(in crate::keys) fn link_to(&self, name: &OsStr) -> io::Result<()> {
            fs::hard_link(self.path.with_file_name(name), &self.path)
        }

        /// A directory cannot be opened for this here.
        pub(in crate::keys) fn sync_dir(&self) -> io::Result<()> {
            Ok(())
        }
    }
}
