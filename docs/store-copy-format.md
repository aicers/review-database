# Format of store copies and endpoint exports

`review-database` writes two kinds of output for a backup of a whole
installation:

- a **store copy**: everything in the store, consistent as of one moment;
- an **endpoint export**: the rows of the tables `REview` uses to admit
  endpoints and to choose the documents it sends them, as of one moment.

This document is the contract between the program that writes an output and
the program that restores from it. It describes format version 1.

`backup::begin_copy` and `PendingCopy::finish` make a store copy,
`backup::export_endpoint_tables` makes an endpoint export, and
`backup::check_output` checks either one.

## Layout

An output is a directory. It has mode `0700` from the moment it exists.

A store copy:

```text
<output>/
  finished
  manifest.json
  states.db/          a RocksDB database
  classifiers/        the classifier files of the models
  pretrained/         the pretrained models
```

An endpoint export:

```text
<output>/
  finished
  manifest.json
  tables/             one file for each exported table
```

Everything below an output is a directory or a regular file. There are no
symbolic links and no special files.

## Finished or not

`finished` is the mark of a finished output. It becomes visible, by a rename,
only after everything else is on disk. **An output without a file `finished`
is not finished, and nothing in it may be used**, whatever else it holds: the
process that made it failed, died, or is still running.

The file is one line of ASCII text: the SHA-256 of `manifest.json` as 64
lowercase hexadecimal digits, two spaces, `manifest.json`, and a line feed.
`sha256sum --check finished`, run in the output, reads it. If the hash is not
that of `manifest.json`, the output is damaged.

## Manifest

`manifest.json` is a JSON object in UTF-8. That of a store copy:

```json
{
  "format_version": 1,
  "kind": "store-copy",
  "database_format": "0.63.0",
  "started_at": "2026-12-30T01:02:03.123456789Z",
  "directories": [
    "classifiers",
    "classifiers/model_1",
    "pretrained",
    "states.db"
  ],
  "files": [
    {
      "path": "classifiers/model_1/classifier_1.bin",
      "size": 3,
      "sha256":
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    }
  ]
}
```

That of an endpoint export:

```json
{
  "format_version": 1,
  "kind": "endpoint-export",
  "database_format": "0.63.0",
  "started_at": "2026-12-30T01:02:03.123456789Z",
  "directories": [
    "tables"
  ],
  "files": [
    {
      "path": "tables/senta-active-list.rows",
      "size": 0,
      "sha256":
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    }
  ],
  "tables": [
    {
      "name": "senta active list",
      "file": "tables/senta-active-list.rows",
      "rows": 0
    }
  ]
}
```

The lists of both examples are shortened.

- `format_version`: the version of this format, an integer.
- `kind`: `store-copy` or `endpoint-export`.
- `database_format`: the database format of the content, a semantic version.
  It is what the `VERSION` file of a data directory with this content holds.
- `started_at`: when the output was started, in RFC 3339 and UTC, with up to
  nine digits after the decimal point. Every change committed before that time
  is in the output. Changes committed shortly after it may be in it too.
- `directories`: the path of every directory below the output, sorted.
- `files`: every file below the output except `finished` and `manifest.json`,
  sorted by path, with its size in bytes and the SHA-256 of its content as
  lowercase hexadecimal digits.
- `tables`: every exported table with its name, the path of its file, and the
  number of its rows. Only an endpoint export has it.

Paths are relative to the output, and `/` separates their components. They are
UTF-8; an output with a name that is not cannot be made.

The manifest lists everything. A directory or file that is listed but absent,
or present but not listed, means that the output is damaged.

## Versions

A reader proceeds in this order:

1. Without `finished`, the output is not finished.
2. If `finished` does not match `manifest.json`, the output is damaged.
3. If the reader does not know `format_version`, it stops there. It reads
   nothing but `format_version` and `kind` from such a manifest.
4. If it does not know `kind`, it stops there.
5. It compares the directories and files with the manifest.

Every version of the format keeps `finished` as described above, and
`format_version` and `kind` in the manifest.

A later release may add fields to the manifest, tables to an export, and files
and directories to either output, without raising the version. A reader ignores
the fields it does not know, and checks listed files whose purpose it does not
know like any other. The version is raised when a reader of the earlier one
would misread the output. A new kind of output gets a new `kind`.

`format_version` says nothing about `database_format`. A reader of this format
can check and copy content of any database format; whether it can use the
content is for it to decide by `database_format`.

## Store copy

`states.db` is a RocksDB checkpoint: a complete database that RocksDB opens as
it is. It has every column family the store had, those of the endpoint tables
included.

`classifiers/` and `pretrained/` hold what the directories of the same names
in the data directory held, empty directories included. Both are present even
if the store had no such directory. `classifiers/` belongs to the same moment
as `states.db`: the file of the current and that of the previous generation
named by a model record in `states.db` is
`classifiers/model_<model id>/classifier_<generation>.bin`, if the store had
it. There may be classifier files no record names; they do no harm.
`pretrained/` is copied afterwards, while the store is in use.

Other files of the data directory are not in the copy, such as `VERSION`.

### Shared files

The files of `states.db` and `classifiers/` are hard links to those of the
running store wherever that is possible. This has three consequences:

- **Nothing may write to a copy**, open its `states.db` for writing, or change
  the mode or owner of a file in it: the running store would change with it.
  Opening the database for writing also changes files the manifest lists, so
  the check fails afterwards.
- **A copy holds disk space until it is deleted.** The running store replaces
  its files over time, and the space of a file it has removed is not free as
  long as a copy has it. Deleting the copy does not affect the store.
- The destination must be on the file system of the database. Another one is
  refused.

Modes and owners of these files are those of the running store. The files of
`pretrained/` are copies with mode `0600`.

### Putting a copy into a new data directory

1. Check the copy, and that `database_format` is one the installed release
   accepts.
2. Create an empty data directory and an empty backup directory.
3. Copy `states.db`, `classifiers` and `pretrained` into the data directory.
   Copy the files; do not link them. Do not take over `finished` or
   `manifest.json`.
4. Give the files the owner the service runs as. It must be able to read and
   write them all.
5. Write `database_format`, without a line feed, to a file `VERSION` in the
   data directory, and to one in the backup directory. The function
   `write_version_markers` does both.
6. In the `states.db` of the data directory, put an empty value under the key
   `dai restore pending` in the column family `default`. When the store is next
   opened, this makes device identification continue from a safe point before
   the copy, as after the restore of a scheduled backup, and refuse what was
   agreed with its agents after the copy.

The directory can then be opened as a store.

## Endpoint export

The export has one file for each exported table. The manifest names it; its
name has no other meaning.

A file is the rows of the table one after another, in the order of their keys,
and nothing else. A row is:

1. the length of the key in bytes, as an unsigned 32-bit big-endian integer;
2. the key;
3. the length of the value in bytes, as an unsigned 32-bit big-endian integer;
4. the value.

Keys and values are the bytes stored in the column family with the name of the
table, unchanged. Their encoding is part of the database format, not of this
one.

A table without rows has an empty file and `rows` is 0. Restoring an export
replaces each table in `tables` as a whole: all rows of the table are removed
and those of the export are stored. So a table with 0 rows ends up empty, while
a table that is not in `tables` is left alone. All tables are of one moment, so
they are to be replaced together.

### Tables

This lists every table about endpoints, which is every column family whose name
contains `senta` or `endpoint`. The crate declares the same in `ENDPOINT_TABLES`
in `src/tables.rs`. A reader takes the tables of an export from its manifest,
not from this list, since another release may export others.

Exported:

- `senta endpoint installs`
- `senta endpoint customers`
- `senta endpoint keyset documents`
- `senta endpoint recovery key documents`
- `senta endpoint address roots`
- `senta endpoint enrollment attempts`
- `senta endpoints`
- `senta endpoint current documents`
- `senta active list`

Not exported, because a restored old command could run again:

- `senta endpoint commands`

Not exported, because it holds the ends of remote shells, whose commands are
not exported:

- `senta endpoint shell close statements`

Not exported, because a restored old request could unenroll an endpoint again:

- `senta unenroll requests`

Not exported, because it holds observations, by which no endpoint is admitted:

- `senta document results`
- `senta endpoint events`
- `senta endpoint ip history`
- `senta status reports`
- `senta giganto entries`
- `senta giganto last received`
- `senta giganto losses`

Not exported, because device identification derives it from what endpoints
report:

- `dai endpoint reports`
- `dai endpoint addresses`
- `dai endpoints`
- `dai endpoint hardware`

Not exported, because it belongs to the endpoint packs, which are built from
the signature sources:

- `endpoint packs`
- `endpoint pack bytes`
- `endpoint pack markers`
- `endpoint pack guard`

Not exported, because it follows from the signature sources, which are not
exported:

- `signature endpoint results`
- `endpoint target revision`
