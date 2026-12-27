# macOS protected capture experiment

This opt-in branch ports the MacLab 4.7 single-window Glow renderer to the
existing Preferences → Privacy switch. It targets macOS 14.4+ with a recent
Xcode SDK. The default build retains the viewport request from #64.
No protected rendering is attempted on other platforms.

Use only the showcase vault, never real credentials. From the repository root:

```sh
cargo test --locked --features macos-protected-capture --lib glow_boundaries
cargo run --locked --release --features macos-protected-capture --bin rustpass -- --showcase --config "$PWD/target/protected-demo.json"
```

1. Toggle Privacy on. The live UI should remain usable. Test a window screenshot
   and a recording while resizing. Look for the bilingual placeholder in the
   capture and check for any frames showing demo data.
2. Quit and rerun with exactly the same config. Check the switch and repeat
   capture. Turn it off and verify demo data is visible in the capture.
3. With protection enabled, quit and run the **debug** build with failure injection.
   The release bridge excludes this hook.

   ```sh
   env RUSTPASS_CAPTURE_TEST_FAILURE=1 cargo run --locked --features macos-protected-capture --bin rustpass -- --showcase --config "$PWD/target/protected-demo.json"
   ```

   Retry should return to recovery while injection remains active. **Disable
   capture protection** deliberately resumes direct rendering and saves the
   disabled preference. Restart normally to verify it. Use only demo data.
4. Set `RUSTPASS_CAPTURE_STATS=1` for average flip/read time per 120 frames
   and the latest buffer size including row padding. Repeat at different
   scales if available. The synthetic tests below do not verify real displays.

The painter callbacks bracket the frame with an offscreen framebuffer and
a vertically flipped BGRA readback. Only the protected AV layer should receive
those pixels. Renderer failure does not deliberately fall back to direct vault
drawing. A persistent backing-size mismatch or busy renderer exhausts a bounded
retry budget. Test these paths before considering non-demo use. This experiment
cannot guarantee exclusion in all capture tools, prevent external photography,
or lock the database. Separate native windows and system dialogs are out of scope.

Run the platform-independent checks from this directory:

```sh
cc -std=c11 -Wall -Wextra -Werror -pedantic frame_plan_test.c -o /tmp/rp-frame-test
/tmp/rp-frame-test
```
