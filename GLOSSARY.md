# RustPass glossary

Use the same name for the same thing from the welcome screen through the menus, command palette and status messages. Translate the meaning of a control, even when its internal key uses an older name.

## The vault and its file

**Vault** — The collection a person opens, searches and locks. It contains groups and entries. A new vault can exist in memory before its first save. Use *Vault* for the menu, *Recent vaults* on the welcome screen and *Vault settings* for the selected vault. This includes keys such as `menu_database` and `dbs_vault_name`.

**Vault file** — The KDBX file on disk. Use this term when asking for a path or choosing a file. A vault’s display name can differ from its filename. A key file is a separate input used to unlock a vault.

**Database** — In an entry template, the external database the credentials belong to, such as PostgreSQL. A vault can contain several database entries. Keep *Database* for that template and its database name field. Technical KDBX documentation and code may still use `Database`.

## Inside a vault

**Group** — A branch of the vault tree. A group can contain entries and other groups. Moving an entry to another group changes where it appears inside the vault. A *folder* is a location on disk, for example the project folder where someone runs `rp init`.

**Entry** — One saved item, such as a login or a secure note. A *template* suggests fields for a new entry. Changing a template leaves existing entries alone.

**Field** — A named value in an entry. A *section* groups fields within that entry. A *tag* labels an entry for filtering across groups.

**Entry link** — A connection from one entry to another. If Server links to Router, Server lists Router under *Links to other entries* and Router lists Server under *Links to this entry*. Removing the link keeps both entries.

**Field reference** — A pointer to a specific field. Copying a reference copies the pointer. Copying a password copies the value. Keep these actions distinct in menus and confirmations.

**Passkey** — A WebAuthn / FIDO2 public-key credential stored on an entry via `KPEX_PASSKEY_*` attributes (compatible with KeePassXC 2.7.7+). Its private key stays protected inside the KDBX file.

## Actions

- **Open / close** concern the vault tab. **Unlock / lock** concern access to its contents. A locked vault can stay open.
- **Save** writes the vault to a file. **Export** produces a separate representation, which may expose secrets. Keep the export warning explicit.
- **Reload** replaces the open vault with the current vault file on disk. **Merge** combines entries, groups and tombstones from both versions before saving.
- **Copy** places data on the clipboard. **Clone** creates another entry. **Move** changes the group of the existing entry.
- **Preferences** apply to the application. **Vault settings** apply to the selected vault.

## Browser integration

- **Browser connection** is the link between one browser extension installation and one vault. The desktop asks before creating one, and each can be revoked. The protocol behind it calls it an association, and creating one is pairing.
- **Vault search** is an optional permission of one connection that lets the extension list the titles and saved sites of the unlocked vault. It is off by default, and pairing alone never grants it.
- **Fill once** is the non-remembered approval that releases a login found by vault search. It is valid for one request only.
- **Remembered site fill** is a permission stored in the vault for one browser connection, one exact canonical origin and one entry UUID. In **This site** the popup button reads **Fill**; everywhere else it reads **Fill once…**. All logins, searches and `by-uuid` requests always ask in the desktop app, and an entry's Deny list always wins. French: *Remplissage mémorisé*.

## Translation examples

| English | Français | Lietuvių |
| --- | --- | --- |
| Vault | Coffre | Saugykla |
| Vault file | Fichier du coffre | Saugyklos failas |
| Database (entry template) | Base de données | Duomenų bazė |
| Group | Groupe | Grupė |
| Project folder | Dossier du projet | Projekto aplankas |
| Entry | Entrée | Įrašas |
| Field | Champ | Laukas |
| Links to this entry | Liens vers cette entrée | Nuorodos į šį įrašą |
| Vault settings | Réglages du coffre | Saugyklos nuostatos |

These examples illustrate the distinctions. Adding a language still takes one [catalog](locales/README.md). If a new concept is ambiguous, add a short definition and an example that distinguishes it from its nearest neighbour.
