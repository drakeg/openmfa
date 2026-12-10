# UI style guide

Short rules for the admin console, help desk, user portal and Authenticator. Check new screens against these in light and dark mode, at desktop (1280 px) and phone (390 px) widths.

## Building blocks (`frontend/src/ui.tsx`)
- **Colors** come from CSS variables in `styles.css` (`--panel`, `--ink`, `--line`, `--ok`, `--bad`…). Don't hard-code hex values in components; dark mode only works through the variables. QR codes stay on white.
- **Confirmations** use `useConfirm()`. Never `window.confirm`, `alert` or `prompt`. The title names the action and its target ("Delete token ABC123?"); the body says what happens; the button repeats the verb ("Delete", "Revoke"). Use `danger: true` for anything destructive.
- **Feedback** uses `useToast()`: short past tense for success ("User deleted"), the server message for errors.
- **Loading** shows `SkeletonRows` / `SkeletonCard`, not a blank page or "Loading…".
- **Empty lists** use `Empty` with an icon, a title, and one line saying what to do next. When filters are active, say so ("No users match … clear the filters").

## Tables
- Sortable headers use `SortTh`. Lists the server returns whole sort with `sortRows`; paged lists sort on the server (`sort`, `dir`).
- Bulk actions: `useSelection` + `CheckAll` / `CheckOne` + `BulkBar`. Destructive bulk actions confirm with the count ("Delete 12 users?"). Every row a bulk action changes gets its own audit event.
- Wrap wide tables in `.t-scroll`; mark low-priority columns `hide-sm`; use `.stack-sm` for tables that should become one card per row on phones.

## Writing
- Sentence case for titles and buttons. Plain words: "sign-in method", "enrollment link", "temporary code".
- Say what happens and to whom, not how it's implemented.
