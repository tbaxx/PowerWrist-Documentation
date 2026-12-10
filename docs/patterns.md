# Prompt and UX patterns

[Back to the guide](../README.md)

The PowerWrist protocol gives backends a small set of screen primitives and a
positional state array. These patterns build rich, watch-friendly flows on top
of that contract without changing the client or adding server-side sessions.

## Pagination

Long choice lists are slow to scroll on Apple Watch and risk hitting the
client's 10-second timeout if a backend fetches or formats too many records at
once. Slice results into fixed pages (typically 10–20 items) and append a
continuation row when more results remain:

```json
{
  "id": "page:1",
  "text": "More items (page 2)…",
  "icon": "ellipsis.circle",
  "nextPrompt": "choice",
  "nextPromptTitle": "Devices (Page 2)"
}
```

### Parsing page tokens in state

Because PowerWrist appends each selected choice ID to the state array, paging
twice and then selecting an item produces a state like:

```json
["devices", "page:1", "page:2", "sensor_07"]
```

Consume leading `page:<N>` tokens in a loop before interpreting the remaining
tail:

```python
PAGE_RE = re.compile(r"^page:([1-9]\d*)$")

page = 0
while tail:
    match = PAGE_RE.match(tail[0])
    if not match:
        break
    page = int(match.group(1))
    tail = tail[1:]

if not tail:
    return build_page(items, page=page)
return handle_item_selection(tail)
```

- **Start pages at 1 in tokens (`page:1` for the second page):** reject
  `page:0`, negative numbers, and non-numeric values as malformed state.
- **Deterministic ordering:** always include a stable tie-breaker (such as item
  ID) in your sort key so items never jump across page boundaries between
  requests.
- **Keep downstream handlers page-agnostic:** once the loop strips page tokens,
  selecting an item on page 3 runs the exact same code as selecting an item on
  page 1.

## In-list sorting

When users usually want a sensible default order—and only occasionally want to
re-order—place a **Sort** row at the top of the first page instead of forcing an
extra prompt before every search:

```text
Search / Browse → Results [top "Sort: Name (A–Z)" row] → Sort By → Results
```

1. **On page 1 of non-empty results**, prepend a choice item:

   ```json
   {
     "id": "sort",
     "text": "Sort: Name (A–Z)",
     "icon": "arrow.up.arrow.down",
     "nextPrompt": "choice",
     "nextPromptTitle": "Sort By",
     "nextPromptMessage": "Choose sort order"
   }
   ```

   Omit the sort row when there are no results (so empty states stay clean) and
   on pages 2+ (to avoid repeating a header row on small watch screens).

2. **When the tail ends with `"sort"`**, return the `Sort By` choice menu
   without calling downstream APIs. Highlight the currently active option with
   `checkmark.circle.fill` and give every option `id: "sort:<key>"` and
   `nextPrompt: "choice"`.

3. **Combine pagination and sorting in one loop**, resetting `page = 0` whenever
   a sort pair is applied:

   ```python
   page = 0
   sort_by = DEFAULT_SORT
   while tail:
       page_match = PAGE_RE.match(tail[0])
       if page_match:
           page = int(page_match.group(1))
           tail = tail[1:]
           continue
       if tail[0] == "sort":
           if len(tail) == 1:
               return build_sort_menu(current_sort=sort_by)
           if tail[1].startswith("sort:") and tail[1][5:] in SORT_KEYS:
               sort_by = tail[1][5:]
               page = 0
               tail = tail[2:]
               continue
       break
   ```

This handles every combination cleanly:
- `["devices", "sort"]` opens the `Sort By` menu.
- `["devices", "sort", "sort:battery"]` shows page 1 sorted by lowest battery.
- `["devices", "sort", "sort:battery", "page:1"]` preserves battery order on
  page 2.
- `["devices", "page:1", "sort", "sort:battery"]` resets back to page 1.
- `["devices", "sort", "sort:battery", "sensor_07"]` opens item details.

### Practical sorting tips

- **Pick one natural direction per property** on Apple Watch (for example,
  *Newest*, *Largest*, *Lowest battery*, *Offline first*) rather than adding an
  extra Ascending/Descending screen.
- **Sort missing values last:** represent numeric keys as
  `(value is None, -float(value))` (descending) or `(value is None, float(value))`
  (ascending) so items missing a metric never mix with `0`.
- **See it running:** the [sample backend](../examples/backend.py) implements a
  working `devices` flow with pagination and in-list sorting.

## Inline query shortcuts

On Apple Watch, each additional prompt step costs taps and a network round-trip.
A single `text` prompt can support free-text search, blank-for-all browsing, and
lightweight structured filters at the same time:

- Omit `requireNonEmptyText` when an empty submission means "list all" or "show
  latest".
- Document the shortcuts briefly in `nextPromptMessage`, for example:
  `Filter by name or #tag (blank = all)`.
- Parse tokens case-insensitively and keep malformed tokens as literal search
  terms instead of failing the request:

  ```python
  TAG_RE = re.compile(r"^[a-z0-9_.-]+$")

  def parse_query(raw: str) -> tuple[list[str], str | None]:
      terms: list[str] = []
      tag_filter: str | None = None
      for token in raw.split():
          lowered = token.lower()
          if lowered.startswith("#") and TAG_RE.match(lowered[1:]):
              tag_filter = lowered[1:]
          elif lowered.startswith("tag:") and len(lowered) > 4:
              tag_filter = lowered[4:]
          else:
              terms.append(lowered)
      return terms, tag_filter
  ```

- If your prompt message shows `#tag`, accept `#<name>` directly—not only
  `#tag:<name>`—so the parser matches what users naturally type.

## Watch-friendly formatting and Markdown details

Choice lists work best when each row fits in a glance, while full details live
on the final result screen.

- **Compact row metadata:** append short stats in brackets separated by middle
  dots (`·`), such as `Hallway Sensor [21.5 °C · 84%]`. When sorting by a
  metric that is not normally shown in the row (such as a date or duration),
  prepend that metric inside the brackets so the sort order is immediately
  visible.
- **State-driven SF Symbols:** choose `icon` by priority so problems stand out
  first—for example `exclamationmark.triangle` for error/offline/unavailable
  states, filled vs. outline symbols for active/inactive items (`lightbulb.fill`
  vs. `lightbulb`), and `checkmark.circle.fill` to mark the currently selected
  value in a picker.
- **Rich detail cards on the Result screen:** return one item with inline
  Markdown (`**bold**`, `*italic*`, `` `code` ``, and explicit `\n` newlines).
  Avoid headings, tables, or fenced code blocks, which are not rendered as block
  Markdown on the client:

  ```text
  **Hallway Sensor**
  Room: `hallway`
  State: 21.5 °C
  Battery: 84%
  Updated: 2026-01-15 10:30:00 UTC
  ```

## Backend-encrypted choice IDs

PowerWrist's `encrypted: true` flag encrypts `text`, `nextPromptTitle`, and
`nextPromptMessage`, and `encryptText` encrypts submitted `text` inputs. Choice
`id` values are treated as opaque strings by the client and are not encrypted by
PowerWrist itself.

If requests pass through an intermediary you want to keep blind to your domain
data—such as a [cloud relay to an on-prem worker](onprem-relay.md)—your backend
can encrypt choice `id` tokens before returning them:

1. **On response:** encrypt each logical ID (`"sort:battery"`, `"page:1"`,
   `"device:sensor_07"`) with a fresh random IV using the same AES-CBC helper
   used for encrypted display fields, and place that envelope in `id`.
2. **On `POST`:** decrypt each expected choice token in `state`, validate its
   format and allowlist, and reject plaintext or malformed tokens.
3. **With `multiChoice`:** PowerWrist sorts the raw selected IDs, percent-encodes
   each, and joins them with `&`. On the backend, split on `&`, URI-decode with
   `urllib.parse.unquote` (preserving `+`, which appears in standard Base64),
   and then decrypt each component.
4. **Keep root menu IDs stable (for Shortcuts & Spotlight):** PowerWrist caches
   custom backend root prompts from `GET` for Apple Shortcuts (**Open Prompt**)
   and iOS/iPadOS Spotlight, matching selected items by `id`. Keep root menu
   `id` values stable and opaque (such as `"1"`, `"2"`), and encrypt sub-level
   choice IDs instead. If a public edge function serves `GET` directly without
   holding the AES key, store pre-encrypted `text`, `nextPromptTitle`, and
   `nextPromptMessage` strings in that edge response.
5. **Shortcuts replay compatibility:** PowerWrist's **Create Shortcut** helper
   on iPhone and iPad captures the exact final `state` array (including any
   backend-encrypted choice IDs) so **Run Prompt Flow** can replay it in a
   single `POST`. Ensure encrypted choice IDs remain valid on future requests
   rather than tying them to an ephemeral per-session nonce.

See [Encryption](encryption.md#security-boundaries) for the cipher format and
important caveats (AES-CBC is unauthenticated, so always validate decrypted
tokens against an allowlist and enforce HTTPS + HTTP authentication).
