# The fast-decomp project of `pe-gnu-marker.exe`

This directory is the **project** of `pe-gnu-marker.exe` (5145 bytes, SHA-256 `85f846ad0637f89111b288617065e8e9c48a74ba53e5ff2c7f1b884385a0279d`): what is known
about the binary (names, signatures, types, comments) as plain text that survives re-runs, can be
diffed and committed, and shows in every output of `fast-decomp`. Every command that reads
`pe-gnu-marker.exe` picks the project up (`pe-gnu-marker.exe.fdproj/` next to it; `--project DIR` names another one,
`--no-project` ignores it). Run the commands below in the directory that holds `pe-gnu-marker.exe`.

What a record says is an **assertion**: it names and types what the code does, it never changes
what the code does. The text stays exact whatever the records say: a member access the project's
structure does not describe exactly prints raw (`*(uint32_u *)((char *)p + 0x14)`), a wrong
name makes the output misnamed, never wrong. Facts the tool derives itself are `proven` or
`likely`; yours are `asserted`, and the headers say which is which.

## Work in a session

For more than a few commands, **start a session** and keep it running: `fast-decomp serve pe-gnu-marker.exe`
analyses the whole program once (seconds to a few tens of seconds on a game) and then answers
each request in milliseconds, from memory. Its decompiled text is exactly what a full `export`
writes with the current project, before and after your annotations; a one-shot `decompile` of a
large binary prints a local approximation and says so in its header. The session reads one JSON
request per line on standard input and answers one JSON line each on standard output:

```
{"id": 1, "op": "decompile", "function": "main"}
{"id": 1, "ok": true, "token": 0, "result": {"address": ..., "signature": ..., "text": ...}}
```

`{"op": "help"}` lists every operation and its parameters; errors are
`{"ok": false, "error": {"code", "message"}}` and the session goes on. Every answer
carries a `token`: after annotating, `changes_since` with the token of your last reads lists the
functions whose text changed (re-read those). `fast-decomp mcp pe-gnu-marker.exe` serves the same operations
as MCP tools. Records written through the session go to the same `annotations.jsonl` (and
`types.h`) as the commands below; you can also edit those files yourself: the session notices.
Example requests on this binary (each answers `"ok": true`, in this order):

```jsonl
{"id":1,"op":"info"}
{"id":2,"op":"functions","name":"sub_10","limit":5}
{"id":3,"op":"decompile","address":"0x1000"}
{"id":4,"op":"callers","address":"0x1000","depth":2}
{"id":5,"op":"xrefs","function":"0x1000"}
{"id":6,"op":"strings","grep":"e","limit":5}
{"id":7,"op":"annotate","record":{"func":"0x1000","name":"session_item","note":"why you think so"}}
{"id":8,"op":"annotate","types":"struct SessionItem { uint32_t first @ 0x0; };"}
{"id":9,"op":"annotate","record":{"func":"0x1000","sig":"int64_t session_item(struct SessionItem *item)"}}
{"id":10,"op":"changes_since","token":0}
{"id":11,"op":"decompile","function":"session_item"}
{"id":12,"op":"batch","requests":[{"op":"project_status"},{"op":"project_check"}]}
```

## The loop

1. Read a function: `fast-decomp decompile pe-gnu-marker.exe --address ADDR` prints C; `--json` prints the
   text with its facts (names by source, the signature with each parameter's location and
   status, callers, callees, strings, globals, class roles, the project's notes).
2. Record what you concluded with `fast-decomp annotate`: it validates against the binary before
   writing (the address is a function, the C reads against `types.h`, the name is free), so a
   refused record changes nothing and the error says what to fix.
3. Read again: names and types show in that function, in its callers, in every function that
   shares a structure you typed, in `functions`, `xrefs`, exports.
4. `fast-decomp project check pe-gnu-marker.exe` lists every record that does not apply, with file and line.

Record what you are sure of, and say why in `--note`: the next reader (often you, hours later)
needs the evidence, not only the conclusion.

## Files

| File | What | Written by |
| --- | --- | --- |
| `project.toml` | the binary's file name, size, SHA-256, a quick hash, the format | `project init` (do not edit) |
| `annotations.jsonl` | the records, one JSON object per line | `annotate`, or you: append lines |
| `types.h` | your C types | `annotate pe-gnu-marker.exe types --decl ...`, or you: edit freely |
| `AGENTS.md` | this file | `project init` |

## Records (`annotations.jsonl`)

One JSON object per line, about one subject: a function, an instruction, a global, a parameter or
stack object of a function, a member of a structure. Addresses are hexadecimal strings. **The
last record for a key wins**: to change something, append a new record; never edit or reorder
earlier lines. To retract, append the record again with `"delete": true` (its values are
ignored; a subject with `delete` alone retracts everything about it). A line that does not read
is reported and skipped; the others still apply. `by` and `note` are free text kept with the
record (who, and the evidence); `fp` and `size` are the tool's (a fingerprint of the function, so
that the project can follow the binary to a new build later): leave them out when writing by hand.
`project compact` rewrites the file with one line per subject.
Examples on this binary (`sub_1000` at `0x1000`):

```json
{"func":"0x1000","name":"process_item","note":"why you think so"}
{"func":"0x1000","comment":"what it does, in a sentence or two"}
{"line":"0x1000","comment":"prints above the statement of this instruction"}
{"local":{"func":"0x1000","param":1},"name":"item"}
{"local":{"func":"0x1000","frame":"-0x18"},"name":"buffer"}
{"field":{"struct":"Item","offset":"0x0"},"name":"count","type":"int32_t"}
{"func":"0x1000","sig":"int64_t process_item(struct Item *item)"}
{"func":"0x1000","name":"process_item","delete":true}
```

| Subject | Properties | Notes |
| --- | --- | --- |
| `"func": "0x…"` (a function's entry) | `name`, `sig`, `comment` | a name may be C++-qualified (`Player::take_damage`); the C text spells it `Player__take_damage`. A `sig` is a C prototype: its parameters bind in order to the ABI's argument registers and stack slots, its types and names print; it does not rename the function (give `name` too) |
| `"line": "0x…"` (an instruction) | `comment` | printed above the statement that carries the instruction's address (`decompile --addresses` shows them); when none does, in the header |
| `"global": "0x…"` | `name`, `type`, `comment` | the name is used wherever the address prints (`&g_count`), in `globals.h` and `xrefs` |
| `"local": {"func": "0x…", "param": N}` | `name`, `type` | parameter N is `aN` in the text; a `sig` names parameters itself (it wins) |
| `"local": {"func": "0x…", "frame": "-0x18"}` | `name` | the stack object the text calls `local_18` (offset from the stack pointer at entry) |
| `"field": {"struct": "S", "offset": "0x10"}` | `name` and `type`, `comment` | one member of structure `S` without editing `types.h` (both describe one structure; a member at the same place is replaced) |

Analysis assertions (`noreturn`, function starts, jump-table bounds) would change what the code
is taken to do: they are not supported yet and are refused.

## Types (`types.h`)

C declarations (structures, unions, enums, typedefs, function-pointer types), read by
fast-decomp (not by a C compiler: no preprocessor, nothing else needed), with two additions for
what a reverse engineer knows:

```c
struct Item @size(0x40) {     /* @size: the structure's size, when known */
    int32_t count @ 0x0;      /* @ offset: the member is exactly there */
    struct Item *next @ 0x8;
    char name[16];            /* without @: C's layout, after the previous member */
};
enum Flags @flags { VISIBLE = 1, ACTIVE = 2, DIRTY = 4 };   /* @flags: values print as VISIBLE | DIRTY */
typedef struct Item Item;
```

The built-in names are C's (`int`, `unsigned long`...), `<stdint.h>`'s (`int32_t`...), `size_t`,
`bool`, and Windows' integer names (`BYTE`, `WORD`, `DWORD`, `QWORD`, `BOOL`, `LONG`, `UINT`...);
declare any other (`typedef void *HANDLE;`).
`long` is 4 bytes on this binary's ABI.

**A structure takes effect where a value is anchored to it**: a `sig` parameter or result of type
`struct Item *`, a parameter record, a global's type, a member of type `struct Item *` of another
anchored structure, or a C++ class of the class model with the same name (`fast-decomp classes
pe-gnu-marker.exe` lists them; the class's fields are named by your members). The structure the analysis
recovered for that value (`struct s_<hex>_<n>` in the text) *is* then `struct Item`, in every
function that shares it: your members name its accesses (`p->count`), the accesses you did not
describe keep their `f0x<offset>_<bits>` names, and an access that overlaps a member without
being it prints raw. Do not write `s_<hex>` names in records: they are the analysis's and may
change.

## Commands

```sh
fast-decomp decompile pe-gnu-marker.exe --address 0x1000
fast-decomp decompile pe-gnu-marker.exe --address 0x1000 --json
fast-decomp annotate pe-gnu-marker.exe func 0x1000 --name process_item --note "why you think so"
fast-decomp annotate pe-gnu-marker.exe types --decl "struct Item { int32_t count @ 0x0; struct Item *next @ 0x8; };"
fast-decomp annotate pe-gnu-marker.exe func 0x1000 --sig "int64_t process_item(struct Item *item)"
fast-decomp annotate pe-gnu-marker.exe field Item 0x10 --name flags --type uint32_t --dry-run
fast-decomp annotate pe-gnu-marker.exe line 0x1000 --comment "the interesting part starts here"
fast-decomp annotate pe-gnu-marker.exe param 0x1000 1 --name item
fast-decomp decompile pe-gnu-marker.exe --function process_item
fast-decomp project check pe-gnu-marker.exe
fast-decomp project status pe-gnu-marker.exe
fast-decomp annotate pe-gnu-marker.exe --batch new.jsonl --dry-run
fast-decomp annotate pe-gnu-marker.exe func 0x1000 --name process_item --delete
fast-decomp project compact pe-gnu-marker.exe
fast-decomp functions pe-gnu-marker.exe --name process_item
fast-decomp xrefs pe-gnu-marker.exe --address 0x1000
```

- `annotate` writes one record (`func`, `global`, `line`, `field STRUCT OFFSET`, `param FUNC N`,
  `frame FUNC OFFSET`), or appends declarations to `types.h` (`types --decl`). It refuses what
  does not validate, and says why: an address that is no function entry (and which function
  holds it), a name another function or global already has (and a free one), C that does not
  read (where), a type `types.h` does not declare (and the closest name). `--dry-run` checks
  without writing; `--json` reports each record as an object.
- `annotate pe-gnu-marker.exe --batch FILE` takes many records in one call (one per line, the format above;
  `-` reads standard input): the valid ones are written, each line gets its result. After
  reading fifty functions, record fifty names in one call: each call loads the binary once.
- `project check` exits with 1 when a record is an error; `--json` for a list to work through.
- `project status` counts what is named by the project, by the binary, and still unnamed.
- `functions pe-gnu-marker.exe --name TEXT`, `xrefs`, `strings`, `classes`, `export` all show the project.
  `export` writes the project's types into `types.h` and marks project names `user` in `index.tsv`.
- `decompile --json` fields: `address`, `name`, `c_name`, `name_source` (`user` for yours),
  `replaces`, `signature` (`text`, `source`, `params` with `name`, `location`, `status`:
  `asserted`, `proven` or `likely`; `result`), `callees`, `callers`, `strings`, `globals`,
  `classes`, `project` (`comment`, `line_comments`, `notes`: what could not apply), `diagnostics`,
  `text`.

## Things to know

- Keys are addresses (and structure names with offsets), never display names: renaming never
  breaks a record.
- The C text needs unique identifiers: a name is spelled as one (`A::b` → `A__b`) and must be
  free; `annotate` says which name has it. Parameter and stack names must not hide a global's.
- The session's texts and `export`'s apply your structure everywhere the program shares it. A
  one-shot `decompile` prints the same text on binaries of up to 25,000 functions (or with
  `--exact`, after analysing the whole program); on larger ones it prints the function with its
  callees only (`--local`), which shows your structure only where its own code or its callees
  connect the value to an anchor, and its header says so.
- Facts printed `/* likely */` or listed on a `// likely:` line are the analysis's guesses: a good
  place to look for things to confirm and record.
