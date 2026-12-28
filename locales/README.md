# Add a UI language

See the [RustPass glossary](../GLOSSARY.md) for the meanings of UI terms.

Copy `locales/en.toml` to a two- or three-letter language file such as
`locales/lt.toml`. Set `name` to the language's own name, choose the integer
plural rule, and translate the values. Submit just the new TOML file.
The build embeds catalogs, so restart after rebuilding. No runtime files,
Rust changes or native UI edits are needed for a supported rule and script.

- Keep keys, shortcut bindings, row order and Auto-Type tokens unchanged.
  Preserve the order of positional `{}` arguments. Use `\n` for line breaks.
- Use `one` for singular at 1, `zero_one` for 0 and 1, or `other` for
  invariant text. The first two require `one` and `other` forms.
  For `lithuanian` provide `one`, `few` and `other` (1, 2, 10 respectively,
  with 11–19 using other). New grammatical rules require generator support.
- Keep both English and French complete. Aim for 100% on new submissions.
  Missing community keys inherit English, including its plural rule. Omit
  a whole plural table if unavailable. Blank strings are rejected.
- Run `cargo test --locked`. Incomplete catalogs produce a build warning
  with coverage and missing keys. To preview, run
  `cargo run --locked --bin rustpass -- --showcase --lang lt` with your code.
  Check accents, truncation and plural forms. New scripts may need font work.

Language selection uses the base code, so `fr-CA` resolves to `fr`.
The test catalog in `tests/fixtures` is never shipped.
