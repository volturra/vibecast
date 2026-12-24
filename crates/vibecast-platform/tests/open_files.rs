//! In its own process, because the limit applies to the whole process.
#![cfg(unix)]

use rustix::process::{getrlimit, setrlimit, Resource, Rlimit};

#[test]
fn a_low_open_file_limit_is_raised() {
    let before = getrlimit(Resource::Nofile);
    let low = Rlimit {
        current: Some(256),
        ..before
    };
    setrlimit(Resource::Nofile, low).unwrap();

    vibecast_platform::raise_open_file_limit();

    let wanted = before.maximum.map_or(10_240, |max| max.min(10_240));
    let after = getrlimit(Resource::Nofile);
    assert_eq!(after.current, Some(wanted));
    assert_eq!(after.maximum, before.maximum);

    // A higher limit stays as it is. macOS may refuse to set one.
    if cfg!(target_os = "linux") && before.maximum.is_none_or(|max| max > wanted) {
        let high = Rlimit {
            current: Some(wanted + 1),
            ..before
        };
        setrlimit(Resource::Nofile, high).unwrap();
        vibecast_platform::raise_open_file_limit();
        assert_eq!(getrlimit(Resource::Nofile).current, Some(wanted + 1));
    }
}
