cosmic-files = COSMIC Files
comment = File manager for the COSMIC desktop
keywords = Folder;Manager;
empty-folder = Empty folder
empty-folder-hidden = Empty folder (has hidden items)
empty-folder-susceptible-hidden = Susceptible samples are hidden
empty-folder-lab-genes-hidden = No files of the selected TB Lab genes
no-results = No results found
filesystem = Filesystem
home = Home
networks = Networks
remotes = Remotes
notification-in-progress = File operations are in progress
trash = Trash
recents = Recents
undo = Undo
today = Today

# Desktop view options
desktop-view-options = Desktop view options...
show-on-desktop = Show on Desktop
desktop-folder-content = Desktop folder content
mounted-drives = Mounted drives
connected-drives = Connected drives
trash-folder-icon = Trash folder icon
icon-size-and-spacing = Icon size and spacing
icon-size = Icon size
grid-spacing = Grid spacing

# List view
name = Name
modified = Modified
trashed-on = Trashed
size = Size

# Progress footer
details = Details
dismiss = Dismiss message
operations-running = {$running} {$running ->
    [one] operation
    *[other] operations
  } running ({$percent}%)...
operations-running-finished = {$running} {$running ->
    [one] operation
    *[other] operations
  } running ({$percent}%), {$finished} finished...
pause = Pause
resume = Resume

# Dialogs

## Compress Dialog
create-archive = Create archive

## Copy To Dialog
copy-to-title = Select copy destination
copy-to-button-label = Copy

## Extract Dialog
extract-password-required = Password required
extract-to = Extract To...
extract-to-title = Extract to folder

## Download Dialog
download-to = Download To...
download-to-title = Download to folder

## Empty Trash Dialog
empty-trash = Empty trash
empty-trash-title = Empty trash?
empty-trash-warning = Items in the Trash folder will be permanently deleted

## Mount Error Dialog
mount-error = Unable to access drive

## Move To Dialog
move-to-title = Select move destination
move-to-button-label = Move

## New File/Folder Dialog
create-new-file = Create new file
create-new-folder = Create new folder
file-name = File name
folder-name = Folder name
file-already-exists = A file with that name already exists
folder-already-exists = A folder with that name already exists
name-hidden = Names starting with "." will be hidden
name-invalid = Name cannot be "{$filename}"
name-no-slashes = Name cannot contain slashes

## Open/Save Dialog
cancel = Cancel
create = Create
open = Open
download = Download
open-file = Open file
open-folder = Open folder
open-in-new-tab = Open in new tab
open-in-new-window = Open in new window
open-item-location = Open item location
open-multiple-files = Open multiple files
open-multiple-folders = Open multiple folders
save = Save
save-file = Save file

## Open With Dialog
open-with-title = How do you want to open "{$name}"?
browse-store = Browse {$store}
other-apps = Other applications
related-apps = Related applications
context-action = Context action
context-action-confirm-title = Run "{$name}"?
context-action-confirm-warning = This will run on {$items} {$items ->
    [one] item
    *[other] items
  }.
run = Run

## Permanently delete Dialog
selected-items = The {$items} selected items
permanently-delete-question = Permanently delete?
delete = Delete
permanently-delete-warning = {$target} will be permanently deleted. This action can't be undone.

## Rename Dialog
rename-file = Rename file
rename-folder = Rename folder
rename-confirm = Rename

## Change Sidebar Label Dialog
sidebar-label = Sidebar label

## Replace Dialog
replace = Replace
replace-title = "{$filename}" already exists in this location
replace-warning = Do you want to replace it with the one you are saving? Replacing it will overwrite its content.
replace-warning-operation = Do you want to replace it? Replacing it will overwrite its content.
original-file = Original file
replace-with = Replace with
apply-to-all = Apply to all
keep-both = Keep both
skip = Skip

## Set as Executable and Launch Dialog
set-executable-and-launch = Set as executable and launch
set-executable-and-launch-description = Do you want to set "{$name}" as executable and launch it?
set-and-launch = Set and launch

## Metadata Dialog
open-with = Open with
owner = Owner
group = Group
other = Other
mixed = Mixed
### Mode 0
none = None
### Mode 1 (unusual)
execute-only = Execute-only
### Mode 2 (unusual)
write-only = Write-only
### Mode 3 (unusual)
write-execute = Write and execute
### Mode 4
read-only = Read-only
### Mode 5
read-execute = Read and execute
### Mode 6
read-write = Read and write
### Mode 7
read-write-execute = Read, write, and execute

## Favorite Path Error Dialog
favorite-path-error = Error opening directory
favorite-path-error-description =
    Unable to open "{$path}"
    "{$path}" might not exist or you might not have permission to open it

    Would you like to remove it from the sidebar?
remove = Remove
keep = Keep

# Context Pages

## About
repository = Repository
support = Support
modified-by = Modified by Michael Meuli, 2026
fork-repository = Fork repository

## Add Network Drive
add-network-drive = Add network drive
add-remote-drive = Add remote drive
connect = Connect
connect-anonymously = Connect anonymously
connecting = Connecting...
domain = Domain
enter-server-address = Enter server address
network-drive-description =
    Server addresses include a protocol prefix and address.
    Examples: ssh://192.168.0.1, ftp://[2001:db8::1]
### Make sure to keep the comma which separates the columns
network-drive-schemes =
    Available protocols,Prefix
    AppleTalk,afp://
    File Transfer Protocol,ftp:// or ftps://
    Network File System,nfs://
    Server Message Block,smb://
    SSH File Transfer Protocol,sftp:// or ssh://
    WebDAV,dav:// or davs://
remote-drive-description =
    Enter an SSH address: ssh://[user@]host[:port][/path], for example ssh://alice@cluster.example.org/home/alice. sftp:// works too.
    You log in with your SSH key (ssh-agent, ~/.ssh/config or ~/.ssh/id_*), not a password.
network-drive-error = Unable to access network drive
remote-access-error = Unable to access remote server
remote-host-key-title = Trust this server?
remote-host-key-body = {$host} is not in your ~/.ssh/known_hosts yet, so its identity can't be confirmed automatically. Its {$algorithm} host key fingerprint is:

    {$fingerprint}

    Only continue if this matches the fingerprint published by the server's administrator. The key will be saved to ~/.ssh/known_hosts and checked on every later connection.
remote-host-key-accept = Trust and connect
password = Password
remember-password = Remember password
try-again = Try again
username = Username

## Operations
cancelled = Cancelled
edit-history = Edit history
history = History...
no-history = No items in history.
pending = Pending
progress = {$percent}%
progress-cancelled = {$percent}%, cancelled
progress-failed = {$percent}%, failed
progress-paused = {$percent}%, paused
failed = Failed
complete = Complete
compressing = Compressing {$items} {$items ->
        [one] item
        *[other] items
    } from "{$from}" to "{$to}" ({$progress})...
compressed = Compressed {$items} {$items ->
        [one] item
        *[other] items
    } from "{$from}" to "{$to}"
copy_noun = Copy
pasted-image = Pasted Image
pasted-text = Pasted Text
pasted-video = Pasted Video
creating = Creating "{$name}" in "{$parent}"
created = Created "{$name}" in "{$parent}"
copying = Copying {$items} {$items ->
        [one] item
        *[other] items
    } from "{$from}" to "{$to}" ({$progress})...
copied = Copied {$items} {$items ->
        [one] item
        *[other] items
    } from "{$from}" to "{$to}"
deleting = Deleting {$items} {$items ->
        [one] item
        *[other] items
    } from {trash} ({$progress})...
deleted = Deleted {$items} {$items ->
        [one] item
        *[other] items
    } from {trash}
emptying-trash = Emptying {trash} ({$progress})...
emptied-trash = Emptied {trash}
extracting = Extracting {$items} {$items ->
        [one] item
        *[other] items
    } from "{$from}" to "{$to}" ({$progress})...
extracted = Extracted {$items} {$items ->
        [one] item
        *[other] items
    } from "{$from}" to "{$to}"
setting-executable-and-launching = Setting "{$name}" as executable and launching
set-executable-and-launched = Set "{$name}" as executable and launched
setting-permissions = Setting permissions for "{$name}" to {$mode}
set-permissions = Set permissions for "{$name}" to {$mode}
moving = Moving {$items} {$items ->
        [one] item
        *[other] items
    } from "{$from}" to "{$to}" ({$progress})...
moved = Moved {$items} {$items ->
        [one] item
        *[other] items
    } from "{$from}" to "{$to}"
permanently-deleting = Permanently deleting {$items} {$items ->
        [one] item
        *[other] items
    }
permanently-deleted = Permanently deleted {$items} {$items ->
        [one] item
        *[other] items
    }
removing-from-recents = Removing {$items} {$items ->
        [one] item
        *[other] items
    } from {recents}
removed-from-recents = Removed {$items} {$items ->
        [one] item
        *[other] items
    } from {recents}
renaming = Renaming "{$from}" to "{$to}"
renamed = Renamed "{$from}" to "{$to}"
restoring = Restoring {$items} {$items ->
        [one] item
        *[other] items
    } from {trash} ({$progress})...
restored = Restored {$items} {$items ->
        [one] item
        *[other] items
    } from {trash}
unknown-folder = unknown folder

## Open with
menu-open-with = Open with...
default-app = {$name} (default)
search-application = Search by app name

## Show details
show-details = Show details...
type = Type: {$mime}
items = Items: {$items}
item-size = Size: {$size}
item-created = Created: {$created}
item-modified = Modified: {$modified}
item-accessed = Accessed: {$accessed}
calculating = Calculating...
checksum = {$kind} checksum
calculate = Calculate
error = Error

## Settings
settings = Settings
single-click = Single click to open
show-recents = Recents folder in the sidebar

### Appearance
appearance = Appearance
theme = Theme
match-desktop = Match desktop
dark = Dark
light = Light

### Type to search
type-to-search = Type to search
type-to-search-recursive = Searches the current folder and all subfolders
type-to-search-enter-path = Enters the path to the directory or file
type-to-search-select = Selects the first matching file or folder

# Context menu
add-to-sidebar = Add to sidebar
clear-recents-history = Clear Recents history
compress = Compress...
copy-to = Copy to...
delete-permanently = Delete permanently
eject = Eject
extract-here = Extract
new-file = New file...
new-folder = New folder...
open-in-terminal = Open in terminal
move-to = Move to...
move-to-trash = Move to trash
restore-from-trash = Restore from trash
remove-from-sidebar = Remove from sidebar
change-sidebar-label = Change sidebar label
sort-by-name = Sort by name
sort-by-modified = Sort by modified
sort-by-size = Sort by size
sort-by-trashed = Sort by delete time
remove-from-recents = Remove from recents

## Desktop
change-wallpaper = Change wallpaper...
desktop-appearance = Desktop appearance...
display-settings = Display settings...

# Menu

## File
file = File
new-tab = New tab
new-window = New window
reload-folder = Reload folder
rename = Rename...
close-tab = Close tab
quit = Quit

## Edit
edit = Edit
cut = Cut
copy = Copy
copy-path = Copy path
paste = Paste
select-all = Select all

## View
zoom-in = Zoom in
default-size = Default size
zoom-out = Zoom out
view = View
grid-view = Grid view
list-view = List view
show-hidden-files = Show hidden files
show-susceptible-samples = Show susceptible samples
tb-lab-genes = TB Lab genes
only-show-selected-genes = Only show selected genes
show-as-samples = Show as samples
show-sequence-analysis = Show sequence analysis
sequence-analysis = Sequence analysis
list-directories-first = List directories first
gallery-preview = Gallery preview
menu-settings = Settings...
menu-about = About COSMIC Files...

## Sort
sort = Sort
sort-a-z = A-Z
sort-z-a = Z-A
sort-newest-first = Newest first
sort-oldest-first = Oldest first
sort-smallest-to-largest = Smallest to largest
sort-largest-to-smallest = Largest to smallest


menu-tb-profiler-settings = TB profiler settings...
tb-profiler-settings = TB profiler settings
run-tb-profiler = Run TB-Profiler
blast-at-ncbi = BLAST at NCBI
export-alignment-pdf = Export alignment PDF
creating-alignment-pdfs = Creating alignment PDFs…
alignment-pdfs-written = Alignment PDFs saved: {$count}
delete-tb-profiler-results = Delete TB-Profiler results
delete-tb-profiler-results-title = Delete TB-Profiler results?
delete-tb-profiler-results-warning = All files in {$dir} on the server will be permanently deleted.
remote-delete-warning = {$target} will be permanently deleted from the server. There is no trash, so this can't be undone.
delete-remote-files = Delete Remote files
delete-remote-file = Delete Remote file
tb-profiler-error = TB Profiler Error
tb-profiler-config-error = TB Profiler Configuration Error
tb-profiler-config-error-body = Pair suffixes are not configured. Please set them in TB Profiler settings.
delete-remote-files-error = Some files on remote could not be deleted
tb-profiler-success = TB-Profiler started
ok = OK
delete-remote-files-success = Deleted remote files sucessfully

## Alignment PDFs (src/sequencing/alignment_pdf): text in the PDFs and the export summary
alnpdf-saved-in = {$name}: saved in {$folder}
alnpdf-no-folder = {$name}: no folder configured
alnpdf-exists = {$name}: already exists
alnpdf-skipped = {$name}: skipped, {$reason}
alnpdf-failed = {$name}: failed, {$reason}
alnpdf-no-known-gene = the file name names no known gene
alnpdf-cannot-read = cannot read the file
alnpdf-poor-read = poor read ({$reason})
alnpdf-no-alignment = no alignment with at least {$identity}% identity
alnpdf-cannot-create = cannot create the PDF
alnpdf-too-many-copies = more than {$max} exports of {$stem} in {$folder}
alnpdf-no-match = the read matches no reference
alnpdf-no-align = the read doesn't align to {$reference}
# Heading
alnpdf-file = File: {$file}
alnpdf-primer = Primer: {$primer}
alnpdf-primer-unnamed = Primer: not named in the file name
alnpdf-primer-binds = binds {$from} to {$to} ({$detail})
alnpdf-mismatches = { $count ->
    [0] no mismatch
    [one] 1 mismatch
   *[other] {$count} mismatches
}
alnpdf-reverse-strand = reverse strand
alnpdf-primer-far = far from the read: shown on the gene map only
alnpdf-primer-no-sequence = no sequence in primers.tsv
alnpdf-primer-no-bind = does not bind {$reference} (the reference shown)
alnpdf-amplicon = amplicon {$amplicon}: {$from} to {$to} ({$length} bp)
alnpdf-species-ncbi = Species (NCBI): {$species}
alnpdf-species-gtdb = Species (GTDB): {$species}
alnpdf-result = Result: {$verdict}
alnpdf-calls = Calls: {$calls}
alnpdf-susceptible = susceptible
alnpdf-resistant = RESISTANT
alnpdf-no-verdict = no susceptibility verdict
alnpdf-created = Created by cosmic-files on {$date}
# Gene map and reference names
alnpdf-location = Location in the gene: {$gene}, {$length} bp. Read covers {$from} to {$to} ({$covered} bp, {$identity}% identity).
alnpdf-read-label = read
alnpdf-primer-name = primer {$name}
alnpdf-primer-legend = sequencing primer (binding site shaded on the reference)
alnpdf-primer-legend-amplicon = primers of {$amplicon} (binding sites shaded on the reference)
alnpdf-shaded = Shaded bases differ from {$reference}.
alnpdf-gene-of = {$gene} of {$species}
alnpdf-h37rv-numbering = {$gene} (H37Rv numbering)
alnpdf-pnca-numbering = pncA (H37Rv, c. numbering)
alnpdf-rrdr-codons = RRDR codons {$from}-{$to}
# Verdict on the whole read
alnpdf-subject-called = Called region read
alnpdf-subject-whole = Whole read
alnpdf-subject-read = Read
alnpdf-stretch = {$from} to {$to}, {$length} bp
alnpdf-range = {$from} to {$to}
alnpdf-and = and
alnpdf-verdict-not-reached = The read doesn't reach the called region ({$stretch}).
alnpdf-verdict-identical = {$subject} ({$stretch}) identical to {$other}.
alnpdf-verdict-identical-wt = {$subject} ({$stretch}) identical to {$other}: wild type.
alnpdf-verdict-no-difference = No difference from {$other} in the read ({$stretch}), but {$unread}
alnpdf-verdict-differs = {$subject} ({$stretch}) differs from {$other} at {$differences}.
alnpdf-outside-called = Outside the called region (read {$ranges}, not judged): {$shows}
alnpdf-outside-identical = identical to {$other}.
alnpdf-outside-differs = differs from {$other} at {$differences}.
alnpdf-unread = { $count ->
    [one] 1 base unread (N).
   *[other] {$count} bases unread (N).
}
alnpdf-positions = { $count ->
    [one] 1 position
   *[other] {$count} positions
}: {$list}
alnpdf-and-more = and {$count} more
alnpdf-mixed = mixed
# Region table
alnpdf-regions-title = Regions read, differences from {$reference}
alnpdf-col-feature = Feature
alnpdf-col-positions = Positions
alnpdf-col-read-covers = Read covers
alnpdf-col-differences = Differences
alnpdf-col-unread = Unread (N)
alnpdf-col-result = Result
alnpdf-complete = {$range} (complete)
alnpdf-partly-read = {$range} (partly read)
alnpdf-status-resistance = resistance
alnpdf-status-variant = variant / check
alnpdf-status-marker = species marker
alnpdf-wild-type = wild type
alnpdf-not-read = not read
# Alignment blocks and site table
alnpdf-trace-data = Trace data
alnpdf-relevant-positions = Relevant positions
alnpdf-col-site = Site
alnpdf-col-position = Position
alnpdf-col-reference = Reference
alnpdf-col-read = Read
alnpdf-col-detail = Detail
alnpdf-outside-read = (outside read)
alnpdf-no-sites-pnca = No change at any pncA catalogue site in the stretch read (all sites listed below).
alnpdf-no-sites-defined = No resistance or signature positions are defined for this amplicon.
alnpdf-no-sites = No change found at the catalogue positions in the stretch read.
# Sites
alnpdf-erm41-t28 = T28: inducible macrolide resistance
alnpdf-erm41-susceptible = {$base}28: susceptible
alnpdf-erm41-mixed-t28 = mixed base including T
alnpdf-erm41-28-not-read = position 28 not read
alnpdf-erm41-massiliense = subsp. massiliense: erm(41) non-functional, susceptible
alnpdf-erm41-pos-28 = pos. 28
alnpdf-loss-of-function = loss of function
alnpdf-no-catalogue = no resistance catalogue for this species
alnpdf-signature = Signature {$position}: {$base}
alnpdf-sig403-t = T: subsp. chimaera
alnpdf-sig403-c = C: subsp. intracellulare
alnpdf-sig403-other = neither C nor T
alnpdf-sig403-note = M. intracellulare position 403, {$meaning}
alnpdf-sig1248-a = A: M. marinum (and other species)
alnpdf-sig1248-g = G: M. ulcerans, if the read is one of the marinum/ulcerans pair
alnpdf-sig1248-other = neither A nor G
alnpdf-sig1248-note = E. coli position 1248, {$meaning}
# pncA catalogue page
alnpdf-catalogue-title = Catalogue sites graded Assoc w R or Assoc w R - Interim: {$read} of {$total} in the stretch read, {$changed}
alnpdf-not-wild-type = { $count ->
    [0] all wild type
   *[other] {$count} not wild type
}
alnpdf-catalogue-source = Sites: WHO catalogue of mutations in the M. tuberculosis complex, 2nd edition (2023), as distributed in tbdb (github.com/jodyphelan/tbdb, mutations.csv at {$commit}) by Jody Phelan, author of TBProfiler (github.com/jodyphelan/TBProfiler), which the institute's immense pipeline (gitlab.uzh.ch/appliedmicrobiologyresearch/immense) uses. Listed: every site with an allele graded 'Assoc w R' or 'Assoc w R - Interim', the grades that give a resistant verdict (all WHO rows). Changes at other sites are in the site table.
alnpdf-grid-variant = variant
alnpdf-grid-marker = marker
alnpdf-outside-stretch = Outside the stretch read ({$count}): {$sites}
# Comparison PDF
alnpdf-comparison-legend = Upper right: number of differences. Lower left: % identity. Compared over the stretch both sequences cover; a gap counts as a difference.

## Sequence analysis pane (AB1 previews)
seq-chromatogram-unavailable = {$gene} chromatogram view is not available.
seq-loading-chromatogram = Loading chromatogram…
seq-no-species = {$gene} ({$source}): No species identified from {$gene} hits.
seq-species-identification = Species identification ({$gene}, {$source} database):
seq-identity-line = Sequence identity to {$species}: {$identity}% over {$length} bp
seq-identity-span = {$identity}%, {$length} bp
seq-erm41-massiliense = M. abscessus subsp. massiliense: erm(41) is non-functional.
seq-erm41-lof = erm(41) carries a loss-of-function mutation.
seq-macrolide-susceptible = Predicted to be susceptible to macrolides.
seq-macrolide-inducible = Predicted inducible macrolide resistance.
seq-rrl-wt = E. coli positions A2058 and A2059 are wt (macrolide susceptible).
seq-rrl-mutation = Mutation in E. coli A2058 and/or A2059. Predicted macrolide resistance.
seq-rrl-wt-catalogued = A2058 and A2059 are wt, but a catalogued resistance mutation was found. Predicted macrolide resistance.
seq-rrl-mixed = Mixed basecall in E. coli A2058 and/or A2059. Predicted macrolide resistance.
seq-rrl-catalogued = Catalogued resistance mutation found. Predicted macrolide resistance.
seq-poor-read = Poor read: {$reason}.
seq-best-alignment-below = Best alignment: {$identity}% identity, below the {$minimum}% minimum.
seq-no-alignment-min = No alignment with ≥{$minimum}% identity.
seq-aligning = Aligning…
seq-show-anyway = Show alignments anyway
seq-show-below = Show alignments below {$minimum}% identity
seq-alignments-source = Alignments ({$source} database):
seq-open-file = Open {$file}
seq-download-file = Download {$file}
seq-no-align-references = Could not align sequence to references.
seq-no-align-pnca = Could not align sequence to the pncA reference.
seq-sequence-length = Sequence length: {$length}
seq-trimmed-length = Trimmed sequence length: {$length}
seq-average-quality = Average quality score: {$quality}
seq-erm41-identity-heading = Percent identity to erm(41) references of abscessus subspecies:
seq-erm41-lof-snps = erm(41) loss-of-function SNPs:
seq-erm41-no-snps = No erm(41) SNPs found.
seq-ntm-db-commit = (Using commit: {$commit} of ntm-db repository)
seq-erm41-window = Shown are bases 19-39, with position 28 in bold.
seq-reverse-complement = reverse complement
seq-chelonae = 16S and rpoB: Mycobacteroides chelonae
seq-rif-heading = Rifampicin resistance calls
seq-rif-source = (rpoB, WHO mutation catalogue):
seq-rif-not-mtb-rpob = Read does not align to the M. tuberculosis rpoB gene.
seq-no-catalogued-mutation = No mutation at a catalogued site.
seq-rif-species-warning = Warning: best species hit is not M. tuberculosis; the WHO catalogue is validated only for the M. tuberculosis complex.
seq-undetermined = undetermined
seq-label-position-403 = 16S position 403
seq-position-403 = 16S position 403 = {$base} (T: subsp. chimaera, C: subsp. intracellulare)
seq-position-403-window = Shown are 10 bases on each side of position 403 (Soetaert et al. 2016; H37Rv rrs 455), which is in bold.
seq-amikacin-not-covered = Amikacin positions (rrs) are not covered by this read; resistance not assessed.
seq-amikacin-snps = 16S rRNA amikacin resistance SNPs (rrs):
seq-16s-3end-species = 16S and 16S 3'-End: {$species}
seq-label-16s-3end = 16S 3'-End
seq-position-1248-window = Shown are 10 bases on each side of E. coli position 1248, which is in bold.
seq-position-1248 = 16S 3'-End position 1248 = {$base}
seq-16s-3end-only = 16S 3'-End only
seq-aminoglycoside-heading = Aminoglycoside resistance calls
seq-rrs-source = (rrs, WHO mutation catalogue):
seq-streptomycin-not-covered = Streptomycin positions are not covered by this assay.
seq-rrs-species-warning = Warning: best species hit is not M. tuberculosis complex; the WHO catalogue is validated only for that complex.
seq-linezolid-heading = Linezolid resistance calls
seq-rrl-mtb-source = (rrl, WHO mutation catalogue and protocol 32.43604):
seq-rplc-not-assessed = rplC (linezolid, protocol 32.43617) is not assessed here.
seq-rrl-mtb-species-warning = Warning: best species hit is not M. tuberculosis complex; the catalogue and protocol apply only to that complex.
seq-macrolide-snps = 23S rRNA macrolide resistance SNPs (rrl):
seq-rrl-window = Shown in bold are bases corresponding to E. coli positions 2058/2059.
seq-view-alignment = View alignment ({$identity})
seq-pza-heading = Pyrazinamide resistance calls
seq-pnca-source = (pncA, WHO mutation catalogue):
seq-catalogue-sites-read = Catalogue sites read: {$read} of {$listed}
seq-no-catalogued-sites = No catalogued sites covered.
seq-all-wild-type = All sites read are wild type; no other change found.
seq-pza-susceptible = Predicted pyrazinamide susceptible.
seq-pza-resistant = Predicted pyrazinamide resistance.

## Calls, verdicts and warnings of the gene modules (preview and PDFs; the CSV stays English)
call-poor-no-basecalls = no basecalls
call-poor-no-q20 = no part of the read reaches Phred 20
call-poor-too-short = {$length} bp after quality trimming (minimum {$minimum})
call-poor-low-quality = mean quality {$quality} (minimum {$minimum})
call-poor-read-warning = POOR READ: {$reason}.
call-no-species-match = no match >= {$minimum}%
call-no-species-span = no alignment >= {$minimum} bp
call-undetermined = undetermined
call-position-undetermined = Position {$position} undetermined
call-erm41-position-mixed-t = Position 28 mixed, includes T
call-rrl-position-wt = A2058/A2059 wildtype
call-rrl-position-mutation = Mutation 2058/2059
call-rrl-position-undetermined = 2058/2059 undetermined
call-rrl-position-mixed = Mutation 2058/2059 (mixed basecall)
call-in-primer = {$labels}: in primer, not testable
call-lof = {$label}: loss of function
call-other-in-codon = other change in the codon, not {$label}
call-catalogue = catalogue {$name}
call-promoter-indel = promoter indel (not assessed)
call-inframe-indel = in-frame indel (not assessed)
call-inframe-rrdr-indel = in-frame RRDR indel
call-frameshift = frameshift (check read)
call-unresolved-codon = unresolved codon (check read)
call-unresolved-base = unresolved base, check read
call-stop-codon = stop codon (check read)
call-premature-stop = premature stop (check read)
call-mixed = mixed
call-mixed-bases = mixed {$bases}
call-mixed-untested = mixed, untested
call-untested = untested
call-mutation-untested = mutation, untested
call-rrdr-rule = RRDR rule
call-interim = {$drug} (interim)
call-uncertain = uncertain significance
call-protocol = protocol {$protocol}
call-double-half = part of a double mutation in protocol {$protocol}
call-double-mutation = protocol {$protocol}, double mutation
call-not-validated = [catalogue not validated for this species]
call-rif-no-align = Read does not align to the M. tuberculosis rpoB gene.
call-rif-susceptible = RRDR (codons 426-452) wild type. Predicted rifampicin susceptible.
call-rif-resistant = Predicted rifampicin resistance.
call-rif-check-read = No rifampicin verdict: a stop codon or frameshift was found; check the read.
call-rif-rrdr-not-covered = No rifampicin verdict: the RRDR (codons 426-452) is not covered by this read.
call-rif-codons-not-read = { $count ->
    [one] No rifampicin verdict: RRDR codon {$codons} is not read (not covered, deleted or unclear base).
   *[other] No rifampicin verdict: RRDR codons {$codons} are not read (not covered, deleted or unclear base).
}
call-rif-ungraded = No rifampicin verdict: a change found is not graded as resistance by the WHO catalogue.
call-rrs-mtb-no-align = Read does not align to M. tuberculosis rrs; resistance not assessed.
call-rrl-mtb-no-align = Read does not align to M. tuberculosis rrl; resistance not assessed.
call-predicted-resistance = Predicted {$drugs} resistance.
call-lzd-resistant = Predicted linezolid resistance: {$findings}.
call-not-read = {$sites} not read (not covered, deleted or unclear base); resistance not assessed.
call-no-resistance-at = No resistance mutation found at {$sites}. No susceptibility verdict.
call-no-catalogued-resistance-at = No catalogued resistance mutation at {$sites}; other variants: {$others}. No susceptibility verdict.
call-no-resistance-listed = No resistance mutation found at the listed positions. No susceptibility verdict.
call-no-catalogued-resistance-listed = No catalogued resistance mutation at the listed positions; other variants: {$others}. No susceptibility verdict.
call-warning-mixed = WARNING mixed read: resistance rests on a mixed basecall that also contains a susceptible allele ({$sites}). Check the chromatogram.
call-warning-erm41-mixed = WARNING mixed read: erm(41) position 28 is a mixed basecall that includes T (inducible resistance). Check the chromatogram.
call-warning-hidden-peak = WARNING possible mixed read: second peak {$base} at E. coli {$ecoli} on the forward strand ({$second} vs called A {$called}) is not in the basecall. Do not rely on S. Check the chromatogram.

## Summary PDF report and the phone text of new Microsynth files
report-title = AB1 Susceptibility Report
report-title-new-files = AB1 Report - new Microsynth files
report-heading = {$title}  -  {$date}  ({ $count ->
    [one] {$count} record
   *[other] {$count} records
})
report-col-file = Filename
report-col-gene = Gene
report-col-species-ncbi = Species (NCBI)
report-col-species-gtdb = Species (GTDB)
report-col-susceptible = Susceptible
report-col-calls = Calls
report-no-new-files = No new file has a known gene with a hit >= {$identity} % identity.

## Sample summary (src/sequencing/sample_summary.rs): the PDF; the CSV stays English
summary-title = AB1 Sample Identification
summary-heading = {$title}  -  {$date}  ({ $count ->
    [one] {$count} sample
   *[other] {$count} samples
})
summary-col-sample = Sample
summary-col-status = Status
summary-col-identification = Identification
summary-col-units = Cultures / direct detection
summary-col-flags = Flags / next steps
summary-status-identified = identified
summary-status-discordant = discordant
summary-status-no-call = no call
summary-level-subspecies = subspecies
summary-level-species = species
summary-level-complex = complex
summary-level-genus = genus
summary-level-several-genera = several genera
summary-unit-culture = culture
summary-unit-direct = direct detection
summary-unit = {$unit} ({$genes}): {$call}
summary-unit-discordant = discordant
summary-unit-no-call = no call
summary-reads-without-call = {$without} of {$reads} reads without a call
summary-next-step = next: {$step}
summary-flag-reads-disagree = {$unit}: {$gene} reads disagree ({$reads})
summary-flag-culture-reads-disagree = {$unit}: {$gene} reads disagree ({$reads}) - mixed culture, several cultures or contamination?
summary-flag-genes-disagree = {$unit}: {$genes} ({$call}) and {$gene} ({$other}) disagree
summary-flag-subspecies-disagree = {$unit}: {$genes} ({$call}) and {$gene} ({$other}) disagree on the subspecies; reported at species level
summary-note-16s-alone = {$unit}: 16S alone named {$call}; the refining gene names the species within its group
summary-flag-not-mycobacterial = {$file}: {$call} is not mycobacterial, possibly a contaminant
summary-note-direct-only = direct detection only: no culture read with a call
summary-flag-direct-differs = direct detection ({$direct}) differs from the culture ({$culture})
summary-flag-control-strain = {$call} is the Genus+ control strain of the LightCycler run: rule out a contamination with the control
summary-step-rpob = rpoB sequencing
summary-step-erm41 = erm(41) sequencing (with rpoB)
summary-step-hsp65 = hsp65 sequencing + photochromogenicity
summary-step-rrs3end = 16S 3' end sequencing + photochromogenicity
summary-step-mtbc = differentiation (GenoType MTBC)
