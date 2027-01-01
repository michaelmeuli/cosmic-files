# Remove lab numbers from the git history

Status: done
Priority: high
Blocked by: 02

## Problem

After `lab-data/02` the numbers are still readable in old commits. `lab-data/01` decided to rewrite the
history and force push. This can't easily be undone and changes the commit ids, so a person starts it.

## Done when

- [x] All work is committed and pushed, and a full backup (`git clone --mirror`) is in a private place.
- [x] It is listed which branches and tags of `origin` hold lab numbers, in file contents, file names
      or commit messages.
- [x] Those branches and tags are rewritten, or deleted if no longer needed, and force pushed.
- [x] A search of every remaining branch and tag of a fresh clone finds no real lab number.
- [ ] Releases, their attached files, and pull requests on GitHub are checked for lab numbers.
- [ ] GitHub support is asked to remove cached views of the old commits.
- [x] Commit ids written in docs, tickets and pins to this repository still resolve or are updated.
- [ ] Old local clones are replaced, so that the old history is not pushed again.

## Comments

2027-01-01: Backup made and the affected branches and tags listed, see the private notes. The two
pull-request refs (`refs/pull/1`, `refs/pull/2`) can't be pushed; only GitHub support can drop them.

2027-01-01: History rewritten with git-filter-repo and force pushed: the three docs that moved to the
private folder are dropped from every commit, and every real number in contents and messages is
replaced by its invented one (rules in the private notes). Only the fork's own commits since the
first affected one were rewritten, so upstream's commits and the unaffected refs keep their ids;
the rewrite left no file of the tip changed. `tbprofiler` and 30 tags (`v0.3.6` to `v0.5.4`,
`tbprofiler-v0.1.0` to `-v0.1.6`) were force pushed, the branches `immrefseq`, `ftp`, `matrix` and
`ntfy` deleted. A fresh clone's branches and tags hold no real number. Cited commit ids updated.
Uncommitted local work was carried over untouched (the tip's tree did not change).

Left: `refs/pull/1` and `refs/pull/2` (PRs 1 and 2) still hold the old commits, and only GitHub
support can remove them, along with the cached views; other clones of the old history (other
machines) have to be replaced.

2027-01-01: The build attached to each of the 24 releases of the rewritten tags holds no real
number (they were only in tests and docs). Still open on GitHub: pull requests 1 and 2, whose
pages show the old commits and diffs.

2027-01-01: Closed with two items open, by the maintainer's decision: GitHub support has not been
asked yet (pull requests 1 and 2, cached views, garbage collection across the fork network, since
the old commits are still served by id through this repository and `pop-os/cosmic-files`), and
other clones of the old history have not been checked.
