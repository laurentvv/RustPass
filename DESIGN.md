# RustPass desktop UI

Start with the closest existing screen. Reuse its controls and spacing so a change works across themes, languages and window sizes.

## Place the action

- Follow [the vault view](src/app/vault_view.rs). The tree selects a scope, the list selects an entry and the inspector shows its details. After a move or filter change, clear the inspector if its selection is no longer visible.
- Keep frequent actions visible. Put secondary actions in the relevant context menu. Use `menu_spacing`, `menu_item` and `submenu` with a consistent icon for each action, including nested items. Keep a text label and use the platform shortcut shown elsewhere in the app.
- Keep keyboard navigation immediate. Preserve focus indicators and return focus when a dialog closes. A drag should track the grab point, highlight valid destinations and cancel on Escape.

## Build with shared controls

Use [widgets](src/ui/widgets.rs) and the active `VaultPalette` from [themes](src/ui/themes.rs). Choose colors by role. Pair warnings with text or an icon so color alone never carries the meaning.

| Surface | Start with |
| --- | --- |
| Navigation and lists | `nav_row`, `tree_row`, `entry_row` |
| Inspector | `card`, `field_row`, `section_header` |
| Actions | `primary_button`, `secondary_button`, `icon_button` with a translated tooltip |
| Editors | `modal_dialog`, `form_row`, `dialog_buttons` |
| Potential data loss | `confirm_dialog` with focus on the safe choice |

Keep secrets masked until explicitly revealed. Preserve multiline input and never discard unsaved edits on an accidental dismissal.

## Fit translated text

Use the [glossary](GLOSSARY.md) and [catalog guide](locales/README.md). Let explanatory text wrap. Reserve space for actions before shortening list labels. Keep full values accessible in the inspector while respecting masking. Check both regular and semibold glyphs when adding a script.

## Check the affected states

- Compare English and French in narrow and wide windows. Check light and dark themes, keyboard focus, disabled actions and any nested menus. Include the changed language when relevant.
- For rendering changes, check resizing at 1× and 2× where available. Report untested configurations.
- Use synthetic data for screenshots. For automated previews use `RustPassApp::new_for_test` with `Context::run_ui` under a timeout. For a manual preview use an isolated settings path.

```sh
cargo run --locked --bin rustpass -- --showcase --lang fr --config target/design-preview.json
```
