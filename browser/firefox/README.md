# Firefox connection, vault search and one-time fill (#94)

This slice of the [approved design](../../docs/security-firefox-prototype.md)
pairs Firefox with a vault and supports opt-in toolbar search and one-time fill.
Use a disposable vault and a temporary Firefox 153+ profile. The extension
uses activeTab and scripting for a top-frame document check. There are no
persistent host permissions. Only a deliberate selection can request one login.

## One-time fill check

Run `python3 browser/firefox/fill_fixture.py` on macOS or Linux. The fixture
uses a temporary self-signed certificate. Compare its SHA-256 fingerprint
in a disposable profile before allowing a local exception. Do not install
a system CA. Use synthetic data only. Stop the server with Ctrl+C.

Save an entry for https://127.0.0.1:8787/ and open https://127.0.0.1:8788/.
Type the entry title in the toolbar, then choose Fill once… Compare both ports and
the short ID in RustPass. Cancel, retry and approve. Both fields should
fill without submission. Repeat on the saved port, then with a blank saved
address. Always expect an approval. Switch tabs or reload before approval
and verify nothing fills. The fixture rejects form submission.

The prototype accepts one visible text/email field and one visible password
field in the same form. Ambiguous forms and alternate submit actions are
unsupported. Exact site matches sort first after explicit search.

## Run from the checkout

1. Close other RustPass instances. Build and register the dedicated host once
   per executable path. The installer writes only the current user's
   `org.rustpass.browser` registration. On Windows use the .exe binaries.

   ```sh
   cargo build --locked --bin rustpass --bin rustpass-firefox
   ./target/debug/rustpass-firefox --install
   ./target/debug/rustpass --config ./target/firefox-test.json
   ```

2. Create and save a disposable vault. Enable browser integration in
   Preferences. Leave the KeePassXC registration unchanged. The Firefox
   listener uses the private runtime directory on Linux or TMPDIR on macOS
   and a separate owner-only named pipe on Windows.
3. In Firefox open `about:debugging#/runtime/this-firefox`, load a temporary
   add-on, and select `browser/firefox/addon/manifest.json`. Open RustPass
   in the toolbar, select **Pair**, approve in RustPass and save the vault.
   The toolbar should now say **Connected**. A pairing from the earlier lab
   or the KeePassXC host does not grant access.
4. In Vault settings → Browser, enable Vault search for this pairing,
   apply and save. Open an ordinary HTTPS page such as https://example.org/
   and open the toolbar popup. Type a synthetic entry title in the focused
   field. Opening the popup requests only eligible metadata for the
   verified HTTPS origin via get-logins (url and submitUrl both equal the
   origin). The desktop filters before returning any rows. This requires
   the search opt-in. Only typing a nonblank query or selecting All logins
   requests get-database-entries. Clear the query to return to This site.
   HTTP entries and other ports are not exact matches. Select an account icon to star it for
   this popup only. Closing the popup or losing the session clears favorites.
   Verify that no username, password or saved URL path appears. Confirm that
   switching tabs clears the list, HTTP is refused, and disabling consent
   blocks further searches. The localhost Orbit lab is a separate build.
5. Leave a tab open throughout the checks. Record time to Connected and any
   user actions after sleep/wake, desktop restart with the same vault, and
   event-page suspension. Check lock/unlock, a different vault, pairing
   refusal, and disabling integration during a pending request. No prompt
   should survive disconnect or cross vault boundaries. Repeat with the
   legacy endpoint already occupied by KeePassXC. No page reload should be
   necessary. The desktop's legacy status describes only the legacy socket.
6. Remove the temporary add-on and disposable profile. Remove the manifest
   printed by the installer and, on Windows, its HKCU registration under
   `Software\Mozilla\NativeMessagingHosts\org.rustpass.browser`.

## Boundaries and checks

The dedicated endpoint accepts key exchange, database hash, associate,
test-associate, get-database-entries and get-logins. Both listing and
fill require a verified connection and explicit search consent for that pairing.
A site lookup returns only title, UUID and saved origin. A UUID lookup always
requires **Fill once** in RustPass, even for an exact match. **Cancel** has
keyboard focus. Each approval has 60 seconds from first display. Closing
the toolbar does not cancel a submitted choice. Switching tabs, navigating,
changing the form or disconnecting invalidates it. After approval, return to
the original window and visible form within 12 seconds. The extension never
submits the form or saves a grant.

Minimize RustPass and request **Fill once**. Close and reopen the popup.
It should show **Fill pending** without sending another listing request.
Choose **Cancel fill**. Firefox should reconnect and resume site search.
Restore RustPass and verify that the cancelled request cannot fill the form.
Repeat without cancelling, restore RustPass and decline the prompt. Search
should resume without having to reload the extension.

After granting a login with **Fill & remember**, reload the page and check the
**Fill** label on **This site**. Switch to **All logins** (**Fill once…**) and
back to **This site** (**Fill**), then click **Fill**: the fields must fill
silently with no desktop prompt and without form submission.

Each replacement port starts a new
encrypted session. The key exchange and encrypted replies use the request
nonce incremented as a 24-byte little-endian integer, matching the desktop
protocol after #99. Retry delays double from one second to sixty seconds.
A failed Firefox listener retries independently on the same schedule without
restarting the legacy listener. Time spent waiting behind another request
does not count toward an approval deadline.
Pairing requires user action. IndexedDB holds the wrapped association and
a non-extractable wrapping key in the same profile. This does not protect
against compromise of that profile. The profile stores no login entries.
The bundled TweetNaCl.js 1.0.3 and its public-domain license are unchanged
from the prototype.

Run from the repository root with Rust and Node 22+.

```sh
cargo test --locked --lib firefox
cargo test --locked --lib app::browser
cargo build --locked --bins
npm install --prefix target/firefox-tests --ignore-scripts fake-indexeddb@6
NODE_PATH="$PWD/target/firefox-tests/node_modules" RP_BIN="$PWD/target/debug" node --test browser/firefox/*.test.cjs
```

The standalone proxy is a test fixture for the shared wire format only.
The add-on always connects to the dedicated host. IPC tests require permission
to create a local Unix socket or Windows named pipe.
