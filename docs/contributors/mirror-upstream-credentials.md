# Mirror upstream URLs that carry credentials

Contributor notes on how the mirror engine handles these rules. Operator
procedures are published in [mirrors and air-gap](../mirrors-and-airgap.md) and
[air-gap bundles](../airgap.md), and are maintained there only. Release notes
still need an entry.

## Rule for new URLs

`POST /mirrors` and `PATCH /mirrors/{id}` accept only
`scheme://host[:port]/path`. Userinfo, query strings, fragments, whitespace,
backslashes and URLs without a valid host are refused with 422. Query strings
are refused as a whole because a token can travel under any parameter name.
Validation errors on mirror routes carry only `type`, `loc` and `msg`; the
rejected input is not echoed.

Authenticated upstreams have no replacement yet. Supporting them would mean
holding the credential in the secrets service and handing it to the sync tool
without putting it in the URL.

## Existing mirrors

Upgrading deletes, rewrites and disables nothing. A mirror whose stored URL
carries a credential, or cannot be parsed, is no longer synced: both engines and
the orchestrator refuse it before any tool runs, and an on-demand sync returns
409. A scheduled sync records a failed run whose error says what to do. The
stored configuration, earlier runs and the published tree stay as they are, so
hosts keep being served the last healthy content.

## What reads and outputs show

Stored records are not modified. They are filtered where they leave.

| Surface | Behaviour |
| --- | --- |
| Mirror list and detail | `upstream_url` is redacted and `upstream_url_redacted` is true |
| Run history and `last_sync_error` | Only a fixed category message; any other stored text reads as "recorded detail is not available" |
| Mirror alert history and delivery, including retries | Rebuilt from fixed wording; the stored row keeps its original text |
| Delivery error of a mirror alert, in history and manual retry responses | One fixed category; a retry still records its own outcome on the row |
| Other alert types | Unchanged |
| Mirror serve route | A file kept back by the trace policy returns 404, under any of its paths |
| Air-gap export | Refused for a mirror whose published tree fails the trace policy, or holds any link |
| Air-gap import | A bundle in which any mirror's final tree fails the trace policy is refused before activation |
| Application log | Tool diagnostics are logged with URL credentials removed |

The fixed categories apply to every mirror, whether or not its URL ever carried
a credential, because an edited or removed mirror gives no way to tell what an
older message contains. Detail that used to appear in run history is now found
in the application log.

## Engine behaviour

### Leftover debmirror trace files

One policy covers `project/trace/` at any depth, including whatever links there
lead to. An entry fails it if it names an upstream with userinfo, leads outside
the mirror tree, leads nowhere, is not a file or directory, or cannot be read.
There is no limit on the number or size of entries: everything is inspected, and
files are read in fixed-size chunks.

- A sync whose staging tree holds a failing entry is not signed or published.
- Signing the current published tree is refused the same way, before any key is
  used.
- The serve route returns 404 for a file that is under `project/trace/`, or is
  reached from there by a link, inside a linked directory or as a hard link,
  unless that file was inspected and is clean. This holds under every path to
  it, including its ordinary one. Other files stay served.
- Air-gap export is refused.

Nothing is edited or removed by Praxis. debmirror keeps earlier trace files, and
the same checks refuse such an entry if the upstream itself provides it.

### How downloads are checked

The server inspects everything `project/trace/` leads to, off the event loop,
and records what it found in a private temporary sqlite database, so that
memory use does not grow with the tree. Downloads that arrive together share one
inspection.

| Cost | When it is paid |
| --- | --- |
| Reading every file the trace directory leads to | The first download after a publication; others wait for it |
| A few file system calls: the tree's directory, `project/trace/` and the requested file | Every download, however large the trace tree is |
| A `stat` of every directory and link the inspection passed through | At most once in 30 seconds per mirror and process, when a download arrives |
| A private copy of the requested file, read and inspected | Every download of a file the trace directory leads to, or of one under it |
| Temporary disk space for the record and those copies (`TMPDIR`, else `/tmp` or `/var/tmp`; sqlite also honours `SQLITE_TMPDIR`) | While an inspection is held or a copy is being sent |

Other files are neither read nor copied before they are streamed. A healthy
trace directory holds a few small files, so those copies are small; a package
reached from the trace directory is copied whole for each download of it. Each
mirror uses at most eight worker threads for opening.

#### What invalidates an inspection

The assumption is that a published `live/` tree changes only when Praxis
publishes it, and Praxis never writes into one. Sync, sign-current and air-gap
import each put a new directory in place (see How a tree is published), so
every worker process sees a publication on its next download.

Changes made by any other means, such as by hand during cleanup:

| Change | Noticed |
| --- | --- |
| The requested file is under `project/trace/`, or was found to be reached from there | At once: its copy is inspected |
| Entries added to or removed from `project/trace/` itself, the tree's directory replaced or its top level changed | By the next download |
| Anything deeper: below a subdirectory of `project/trace/`, in a linked directory, a link retargeted, or a file replaced so that it newly becomes reached | At the next check, within 30 seconds |

Do not rely on the third row for new sensitive content: put it in place only
through a sync, which checks `work/` before publishing, or while the mirror is
not being served. Running sign-current after manual work applies the change at
once.

An inspection of something changed in the last two seconds is repeated after two
seconds. If the file system stamps are ahead of the server clock, it counts as
settled once it has stayed the same for that long. An inspection that no
download has used for ten minutes, such as a retired or deleted mirror's, is
discarded with its database within a further five minutes.

Every file of a mirror returns 404 only while the server cannot tell what the
trace directory leads to: a link there leads to a directory outside the tree,
something there cannot be listed, it keeps changing during inspection, or the
temporary database cannot be written. A tree that keeps changing is inspected
again on the next download; the other results are kept for 30 seconds unless
something every download looks at changes first.

#### What is sent

The file is opened first, one component at a time without following links, and
the decision is made about that open file. Replacing, removing or redirecting
the name afterwards does not change what is sent, and if the name moves during
the check, the check is repeated.

A file the trace policy concerns is copied into an anonymous temporary file, the
copy is inspected, and only the copy is sent, whole or in ranges. Rewriting the
original in place, even with its size and times restored, does not reach the
response. A file that changes while being copied is copied again, and refused if
it never holds still. Other files are streamed from the opened original.

`GET` supports single and multiple byte ranges, `If-Range`, `ETag` and
`Last-Modified`. `HEAD` returns 405, as before. For a copied file the `ETag` is
the SHA-256 of its content, and a range with `If-Range` is honoured only if that
names this `ETag`; a date gets the whole file. A file the server cannot open
returns 404. Serving relies on Linux (`O_PATH` and `/proc/self/fd`).

### How a tree is published

`live/` is never written. Sync and sign-current build the next generation in
`.live.next/` beside it and swap the two directory names in one system call
(Linux `renameat2` with `RENAME_EXCHANGE`; the first publication is a plain
rename). A download finds the previous generation or the next one, never a
mixture, and one already being sent finishes as it began.

| Step | Sync | Sign-current |
| --- | --- | --- |
| Build | `rsync` copy of `work/`; a file identical in content to the published one is hard linked | Every published file hard linked, then new signatures replace the old files in the copy |
| Describe | The signed manifest is moved into `snapshots/` | The same, from the signed copy |
| Switch | Exchange `.live.next/` and `live/` | The same |
| Record | The run is committed as `ok` | The same |
| Retire | The previous generation is removed | The same |

Signing, in `work/` for a sync and in the copy for sign-current, is refused
before anything is read or written if a metadata file or its directory resolves
outside the tree being signed. A link at a signature file name is replaced, not
followed.

A failure at any step, including a partial or timed-out copy or a commit that
did not take effect, leaves or puts back the previous generation, removes the
unpublished one and records the run as failed. The next generation stays
published only once its run is on record as `ok`.

### Unsettled publications

Before switching, `.live.journal` records the run and which directory is which.
A publication that is interrupted, cannot tell how its commit ended or cannot
switch back leaves the journal and both directories. Every sync and sign-current
first settles them under the publication lock, even if it then fails for another
reason:

| Left behind | Committed run | What happens |
| --- | --- | --- |
| `.live.next/` and no journal: an interrupted build | Not consulted | `.live.next/` is removed |
| Switched | Not `ok` | The previous generation is published again, the other removed |
| Switched | `ok` | The new generation stays, the previous one is removed |
| Not switched, or switched back | Not `ok` | The unpublished generation is removed |
| Switched back | `ok` | The committed generation is published, the other removed |

While the answer cannot be had, both generations are kept. If a transaction
still holds the run, neither sync nor sign-current claims the mirror. If the run
row is missing, the exchange fails, or the journal or directories do not match
each other, as after restoring the volume from a copy, every sync and
sign-current fails with the publishing category. After a commit of unknown
outcome the previous generation is the one served in the meantime.

The other causes clear by themselves once the condition does. A missing run row,
or a journal and directories that do not match, need an operator: with no sync
or signing running, follow the published guide: it removes the journal only
after the served tree is verified against a successful run, moves no directory by
hand and otherwise keeps everything for a maintainer.

### Records after a handler fails

When a sync or sign-current handler fails unexpectedly, including on a commit
that reported an error, it reads the run again and locks it:

| The run is committed as | What the handler does |
| --- | --- |
| `ok` or `failed` | Writes nothing; settles the publication to match |
| `running`, and nothing holds it | Records it as failed, then settles |
| Held by a transaction, or the database cannot be asked | Writes nothing and reports `unsettled` |

If the generation the records call for cannot be published, the handler also
reports `unsettled`, keeps the journal and both generations and announces no
success, whatever the run row says. Until a later sync or sign-current publishes
it, the records can read `ok` while the previous generation is served. If the
success ends a run of failure, the journal remembers that, and whichever sync or
sign-current publishes the generation sends the recovery alert.

An unsettled run is judged by a later claim, once nothing holds it: a success
that arrived stays, and a run still `running` is failed with the stale category.
The mirror summary is rewritten only while it still shows that very sync as
running, never over a newer run or a later result.

Until a claim has judged it, such a run keeps showing as `running`, and the
on-demand sync and sign-current requests are refused if the mirror summary shows
it too. The next scheduled sync claims the mirror. A disabled mirror is not
scheduled, so enable it to have the run judged.

### Retention while a snapshot is being replaced

Retention drops old run rows in the same transaction that records a sync's
success. Their manifest and signature files are removed only once that success
is confirmed and the new generation is published, so a replacement that fails,
or cannot be confirmed, leaves the previous snapshot on disk, also when only one
run is kept. If the confirmation comes only after the handler has given up, the
files of the dropped runs are not removed later: they stay in `snapshots/`
without a run row. Only exact stored paths show that: an imported mirror's file
names carry the exporting system's run ids. The published guide has the listing.
For the same reason promotion never replaces a file in `snapshots/`: a run whose
number is already taken there fails to publish, and the next one has its own.

Operating requirements and limits:

- The file system under the mirror root must support exchanging directories
  (ext4, XFS and Btrfs do; NFS does not). Where it does not, every publication
  after the first fails and the published tree stays.
- `live/` may be a link to a directory elsewhere, which is then replaced there.
  It must not itself be a mount point.
- A publication needs room for the files that differ from the published ones,
  in addition to `work/`. Reading both trees to compare them costs time on a
  large mirror.
- Sync and sign-current refuse repository metadata that is linked outside the
  tree being signed, including by an absolute link into `live/`.
- If the backend is killed during a publication, `live/` holds one complete
  generation, which after a kill between switch and commit is the uncommitted
  one, until the next sync or sign-current settles it. `.live.next/` is never
  served; copy it with the rest of the mirror directory if it matters as
  evidence.
- A client that fetches several files across a switch can receive an old index
  and a new package list, as with any repository updated in place of its URLs.
  Retrying the update resolves it.
- An air-gap export that runs during a publication is not held to one
  generation. Do not run both at once.

## Air-gap imports

Import applies the trace policy to the final `live/` tree of every mirror in a
bundle, old or new, before anything is activated. The bundle format is
unchanged, and healthy full and delta bundles import as before.

| Bundle | Tree that is checked and installed |
| --- | --- |
| Full | The verified tree in the import staging area: the live files of the signed payload index |
| Delta | The files of the signed manifest, assembled in a scratch directory under `$PRAXIS_MIRROR_ROOT/.airgap-import-assembly/` |

All mirrors of a bundle are checked before any of them is installed. The check
is on the result: a delta on an affected parent is refused unless the delta
replaces every failing file the manifest still lists. Large trace directories
are inspected completely and do not by themselves cause a refusal.

A refusal has the code `mirror_trace_policy_refused` and a fixed message that
names no file content. Then:

- no mirror, run, channel, channel pin or profile is created or changed;
- installed mirrors and their history are only read;
- the import row is `failed`, never `ok`, and the failure is audited;
- the staging directory and assembly scratch of that attempt are removed, and
  other attempts' scratch and the bundle file itself are left alone.

To recover, clean the source mirror, export a new full bundle from it and import
that. Retrying the refused bundle gives the same refusal.

### What a delta installs

A delta installs one regular file for each name in its signed manifest, taken
from the delta or else from the newest installed parent that has it, and nothing
else. The result must then match the manifest fingerprint in the signed bundle
descriptor.

- Aliases, extra files and special files added to a parent are left behind, even
  ones that lead outside the tree. They do not refuse the delta.
- A signed name that a parent holds as a link, or reaches through a linked
  directory, is installed as a regular file with those bytes, provided the link
  ends inside that parent's own tree. Local deduplication therefore does not
  carry over, and the new mirror needs room for each copy.
- A signed name with no such file in any layer, for instance one held only by a
  link leading outside, or holding other bytes, fails the delta with
  `delta_assembly_mismatch`. Import a new full bundle.
- Parents are only read.

Installed delta trees hold no links, so they can be exported onward.

### One attempt, all or nothing

- Pre-flight and execution hold a PostgreSQL advisory lock for the bundle id, on
  a database connection of their own. Another attempt is refused with
  `bundle_already_imported`, reason `import_in_progress`, forced or not.
- A forced retry of a row still `verifying` is also refused for 60 seconds after
  its pre-flight, while its background task may not have started. A row left
  `verifying` or `extracting` by a process that died can be retried with force
  after that.
- Every attempt stages under its own directory name.
- Every mirror directory is created exclusively before anything is moved into
  it. If one already exists, the import fails with `import_destination_exists`,
  installs nothing and leaves that directory alone. If no mirror uses it, move
  it aside and retry with force.
- The mirror, channel and profile rows and the `ok` status are committed in one
  transaction. On any failure before that, the rows are rolled back and exactly
  the directories this attempt created are removed. If the commit took effect
  although it reported an error, nothing is removed. If the database cannot be
  asked, the directories are kept and named in the log.

If the backend is killed during an import, its staging directory, its assembly
directory and any mirror directory it had created remain. Nothing removes them
automatically. Remove them while no import is running, after confirming that no
mirror row uses the mirror directory.

### Mirrors imported before this check

They stay installed; nothing rechecks, edits or removes them. What leaves the
instance is checked when it leaves: the serve route returns 404 for a failing
trace file while serving other files, and export and sign-current are refused.

Neither the import check nor that boundary can see the same bytes stored outside
`project/trace/` as a separate file: a hard link or copy made before the export,
or a target whose link was removed. A bundle carries regular files only, so
nothing marks such a file. Run the trace audit on an older imported mirror and
review its `match-other` lines before assigning it to hosts. A bundle already
built from an affected tree still carries the credential wherever it has been
copied.

Cleaning an imported mirror changes its `live/` tree. A later delta bundle based
on it then fails the assembled-hash check if it relies on a file that was moved;
import a clean full bundle instead.

## Signature-verified RPM mirrors

When `verify_upstream_signature` is on and trust keys are configured, dnf is
told to check the repository signature against exactly those keys, using a
keyring and cache that exist only for the run. This also makes it download
`repodata/repomd.xml.asc`. The existing pre-sign gate then makes its own
decision. A missing signature, a signer outside the trust keys or changed
metadata fails the run and leaves the published tree alone.

## What this cannot clean up

Rotating the credential is the only remedy for copies that already left:

- container and aggregated logs, support bundles and dnf logs written earlier;
- alerts already delivered;
- air-gap bundles already built;
- database and volume backups;
- the stored URL and older messages, which remain in the database.

Also not covered:

- A credential placed in the URL path cannot be recognised.
- Published manifests list a hash for a trace file that is withheld; they do not
  contain its content.
- A copy of such a file that nothing under `project/trace/` leads to is not
  recognised, including one left behind after its link was removed.
- A file that nothing under `project/trace/` is known to lead to is streamed
  without being read; if it is rewritten in place while being sent, the new
  bytes are sent.
- A change made by hand in a published tree, deeper than what every download
  looks at, can go unnoticed for up to 30 seconds; see What invalidates an inspection.
- Compressed files are not unpacked when searched.
- Mirrors imported before import applied the trace policy are not rechecked;
  see Air-gap imports.
- If the backend is killed during a verified RPM sync, the temporary dnf
  directory stays in the container's temporary storage. It holds public keys,
  cache and logs for a URL that carries no credential.
- Signature-verified deb mirrors are outside this change.
