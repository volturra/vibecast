//! Runs the browser player's behaviour tests (`player.test.mjs`) under Node. They
//! need `node` on the `PATH`; set `VIBECAST_SKIP_NODE_TESTS` to run without it.

use std::process::Command;

#[test]
fn browser_player_behaviour() {
    let script = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/player.test.mjs");
    let output = match Command::new("node").args(["--test", script]).output() {
        Ok(output) => output,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            assert!(
                std::env::var_os("VIBECAST_SKIP_NODE_TESTS").is_some(),
                "node is required to test the browser player; \
                 set VIBECAST_SKIP_NODE_TESTS to skip"
            );
            return;
        }
        Err(error) => panic!("failed to run node: {error}"),
    };
    assert!(
        output.status.success(),
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}
