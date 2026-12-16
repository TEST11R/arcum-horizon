use crate::collector_process::{Error, Exchange, REQUEST_LEN, RESPONSE_LEN};
use std::{
    process::Command,
    thread,
    time::{Duration, Instant},
};

fn request() -> [u8; REQUEST_LEN] {
    let mut bytes = [4; REQUEST_LEN];
    bytes[..8].copy_from_slice(b"HZCOL001");
    bytes[40..].copy_from_slice(&1u64.to_be_bytes());
    bytes
}

fn emits(bytes: &[u8]) -> Command {
    let payload: String = bytes.iter().map(|byte| format!("{byte:02x}")).collect();
    let mut cmd = Command::new("/usr/bin/python3");
    cmd.env_clear().args(["-c", "import sys; assert len(sys.stdin.buffer.read()) == 48; sys.stdout.buffer.write(bytes.fromhex(sys.argv[1]))", &payload]);
    cmd
}

fn reap(slot: &mut Exchange) {
    let until = Instant::now() + Duration::from_secs(2);
    loop {
        if slot.reap().unwrap().is_some() {
            return;
        }
        assert!(Instant::now() < until, "fixture child did not exit");
        thread::sleep(Duration::from_millis(5));
    }
}

#[test]
fn requires_exact_correlated_bytes_and_successful_child_exit() {
    let request = request();
    let mut response = [7; RESPONSE_LEN];
    response[..40].copy_from_slice(&request[8..]);
    let mut slot = Exchange::default();
    let budget = Duration::from_secs(1);
    assert_eq!(
        slot.run(emits(&response), &request, budget).unwrap(),
        response
    );
    let mut extra = response.to_vec();
    extra.push(0);
    for bad in [&response[..148], &extra] {
        assert!(matches!(
            slot.run(emits(bad), &request, budget),
            Err(Error::Framing)
        ));
        reap(&mut slot);
    }
    response[2] ^= 1;
    assert!(matches!(
        slot.run(emits(&response), &request, budget),
        Err(Error::Framing)
    ));
    reap(&mut slot);
    assert!(matches!(
        slot.run(Command::new("/usr/bin/false"), &request, budget),
        Err(Error::Exit(_)) | Err(Error::Io(_))
    ));
    reap(&mut slot);
}

#[test]
fn deadline_stops_owned_child_and_requires_reap_before_relaunch() {
    let req = request();
    let mut slot = Exchange::default();
    let mut sleep = Command::new("/usr/bin/sleep");
    sleep.arg("3");
    let start = Instant::now();
    assert!(matches!(
        slot.run(sleep, &req, Duration::from_millis(30)),
        Err(Error::Timeout)
    ));
    assert!(start.elapsed() < Duration::from_secs(1));
    assert!(matches!(
        slot.run(Command::new("/usr/bin/true"), &req, Duration::from_secs(1)),
        Err(Error::OutstandingChild)
    ));
    reap(&mut slot);
    let mut malformed = req;
    malformed[0] ^= 1;
    assert!(matches!(
        slot.run(
            Command::new("/nonexistent-no-spawn"),
            &malformed,
            Duration::from_secs(1)
        ),
        Err(Error::Request)
    ));
}

#[test]
#[ignore = "requires the exact pinned standalone Sentinel CLI"]
fn standalone_sentinel_is_not_a_collector_companion() {
    let sentinel = std::env::var_os("HZ_STANDALONE_SENTINEL_FIXTURE").unwrap();
    let mut cmd = Command::new(sentinel);
    cmd.env_clear();
    let mut slot = Exchange::default();
    let result = slot.run(cmd, &request(), Duration::from_secs(2));
    match result {
        Err(Error::Exit(_) | Error::Framing) => {}
        Err(Error::Io(ref err)) if err.kind() == std::io::ErrorKind::BrokenPipe => {}
        other => panic!("expected a running non-companion process to be denied: {other:?}"),
    }
    reap(&mut slot);
}
