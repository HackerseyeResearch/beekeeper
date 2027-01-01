# Beekeeper

**By HackersEye DFIR** · [https://hackerseye.com/](https://hackerseye.com/)

Beekeeper is a free tool for partial recovery of files encrypted by the Wasp ransomware. In its default mode, Wasp encrypts only the beginning and the end of files larger than 5 MiB (5,242,880 bytes): the first 1 MiB and the last block of up to 1 MiB. Beekeeper recovers usable content from the data between them.

Beekeeper needs no key and no contact with the attacker. It does not decrypt files, and the encrypted blocks stay encrypted.

Read the full research, detection rules and indicators in [Dissecting the Wasp](https://hackerseye.com/blog/dissecting-the-wasp/) by HackersEye.

## Before you start

- Check your backups first. A backup is always better than partial recovery.
- Work on copies. Beekeeper opens the input for reading only and writes to a separate output folder, but you should still run it on copies.
- Keep every encrypted original, even after restoring from backup or if recovery fails. What cannot be recovered today may be recoverable later.
- Do not upload encrypted files to public scanning sites. The record at the end of each file holds an identifier linked to your case.
- Store recovered data securely. It may contain private or confidential information.

## Installation

Requires Python 3.10 or later.

From a copy of this repository:

```sh
python3 -m venv .venv
. .venv/bin/activate
python -m pip install .
beekeeper --help
```

On Windows, activate the environment with `.venv\Scripts\activate`.

To run from the repository without installing the package:

```sh
python -m pip install -r requirements.txt
python -m beekeeper --help
```

## Usage

Inspect a file to see whether it has a Wasp end record and how much of it is untouched:

```sh
beekeeper inspect copies/mailbox.pst.wasp
```

Recover content into a separate folder:

```sh
beekeeper salvage copies/mailbox.pst.wasp --out recovered
beekeeper salvage copies/archive.zip.wasp copies/database.sqlite.wasp --out recovered
```

Keep the original extension before `.wasp` so that Beekeeper can select the right recovery method. Each input gets its own folder inside the output folder. Existing output for that file is never overwritten. The output folder must be different from the folder containing the input.

By default, Beekeeper also writes `untouched.bin`, which keeps the untouched data at its original offsets and fills the missing parts with zeros. Use `--no-raw` to save disk space:

```sh
beekeeper salvage copies/mailbox.pst.wasp --out recovered --no-raw
```

Start with the largest files, since mailboxes, archives and virtual disks usually have the most to give back.

### Interrupted encryption

Sometimes encryption is stopped halfway. Those files keep their old name and size and have no Wasp end record. Use `--no-footer` for them, including files of 5 MiB or less:

```sh
beekeeper salvage copies/database.sqlite --out recovered --no-footer
```

Beekeeper estimates where the damage stops. For types without checksums, such as SQLite, PDF and pictures, check the output with extra care.

## Supported file types

| Type | What Beekeeper returns |
|---|---|
| Outlook PST (Unicode and ANSI) | Mail as `.eml`, with folders and attachments |
| ZIP, DOCX, XLSX, PPTX | Whole parts, each verified by CRC; cut parts separately; Office text as a text file |
| ZIP or GZIP holding one large file | Content after the first point where decoding can restart; bytes that depend on lost data are written as `?` |
| TAR, TGZ | Whole files; files with an unknown byte are named `.incomplete` |
| Flat VMDK, fixed VHD, raw disk images | An image with a new partition table for NTFS, exFAT, FAT32, ext, XFS or LVM volumes |
| VHDX (dynamic) | A VHDX with new headers. Its write log is not replayed |
| Text, CSV, logs, SQL dumps | The untouched text, cut at whole lines |
| PDF | A new PDF with the surviving pages. If page records are lost: text in a substitute font, and pictures on separate pages |
| SQLite | A new database and JSON lines, without the original table and column names |
| PNG, JPEG | The pictures |
| Anything else | The untouched part at its original offsets, for use with other tools |

## Limitations

Beekeeper does not decrypt anything, and the encrypted blocks stay encrypted. It returns nothing from a file of 5 MiB or less that Wasp finished encrypting, and results also depend on what was stored in the first megabyte and in the last block. Wasp can also be told to encrypt more, and everything here applies to files encrypted with its default mode.

Beekeeper does not yet rebuild OST files or SQL Server databases, and the same goes for sparse VMDK files and disk snapshots. For those files, it cuts out the untouched part so that other tools can work on it. We tested disk recovery on Linux volumes. Windows (NTFS) volumes use the same method, but we have not tested one from a real Windows machine.

PST files that use cyclic coding and dynamic VHD files are also not rebuilt.

## Test results

### Files encrypted by Wasp itself

We ran the real program in a closed lab on files with invented content, then compared every recovered item with its original.

| File | Untouched | Recovered |
|---|---|---|
| ZIP, 30 MB | 94.4% | 55 of 60 files, all identical to the originals |
| SQLite database, 10.7 MB | 88.0% | 52,854 of 60,000 rows, none wrong |
| Five text files, 5.2 to 105 MB | 78.6% to 98.0% | The whole middle, identical and at its original position |

In these test files, 78.6% is the lowest measured share left untouched. In a file over 5 MiB encrypted in Wasp's default mode, at least two thirds remains (theoretical minimum 66.7%).

PST, Word, PDF, disk images and GZIP have not yet been tested on files encrypted by Wasp itself.

### Files we encrypted ourselves

For the types below we applied the same format with our own code and generated the content. That tests the recovery, but it is not the same as a file from the real program.

| File | Recovered |
|---|---|
| Outlook PST, 81 MB | 2,323 of 2,400 mails complete and identical |
| Outlook PST, older ANSI format, 43 MB | 1,429 of 1,500 mails |
| Outlook PST, 1.2 GB | 5,994 of 6,000 mails, in 29 seconds on a laptop (counted, not compared) |
| Outlook PST, 81 MB, with 300 more bytes damaged at random | 2,154 of 2,400 mails, and no wrong mail was marked complete |
| PDF, 400 pages | 313 pages with their text |
| PDF with packed objects, 400 pages | Text of 316 pages, in a substitute font, and 315 pictures on separate pages |
| Flat disk image, 70 MB, Linux volume | The whole volume, identical |
| Hyper-V VHDX, 59 MB file, Linux volume | The whole volume, identical |
| ZIP holding one 18 MB text file | 82% of the text, and every byte that was not marked `?` was right |
| GZIP of an 18 MB text file, two compression levels | 83% to 84%, with the same check |
| Compressed TAR, 120 files | 99 files, all identical |
| Word document, 90,000 lines | 56,779 whole lines of text |
| SQLite, two tables, 120,000 rows | 100,425 rows, all identical, returned as a new database |

A real mailbox has years of edits and deletions behind it. Expect lower numbers than these.

## Reading the output

Each recovered input has a `report.json` listing what was found.

Each recovered mail has an `X-Salvage-Status` header:

- `complete`: all parts of that mail that Beekeeper knows about were recovered.
- `partial: ...`: some parts are missing or uncertain. The text after the colon says what, for example `partial: attachment lost`.

Outlook output can also contain:

- `_no_index`: mails whose index entry was lost. They can be old or deleted copies.
- `_loose_attachments`: attachments whose mail was not found.

In text and archives, a `?` can be an unknown byte or a real question mark. See `report.json` for recovery details. Mount rebuilt disk images read-only, and run any file system check only on a copy. Have a person review recovered data before relying on it.

## Running the tests

```sh
python -m pip install -e ".[test]"
python -m pytest -q
```

All test data is generated by the tests and contains no real mail or customer files. Some tests need additional programs: `readpst` from libpst verifies the generated mailboxes independently, `mke2fs` creates Linux disk test images, and `qemu-img` creates VHDX test images. One test runs only on macOS.

## Help with an incident

If you are dealing with Wasp or another ransomware incident, contact the HackersEye 24/7 incident response hotline: **+972 52-425-7718**.

[https://hackerseye.com/](https://hackerseye.com/)

## License

Apache License 2.0. Copyright 2027 HackersEye. See [LICENSE](LICENSE).

**By HackersEye DFIR**
