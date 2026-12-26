# Remove lab numbers from the git history

Status: ready-for-human
Priority: high
Blocked by: 02

## Problem

After `lab-data/02` the numbers are still readable in old commits. `lab-data/01` decided to rewrite the
history and force push. This can't easily be undone and changes the commit ids, so a person starts it.

## Done when

- [ ] All work is committed and pushed, and a full backup (`git clone --mirror`) is in a private place.
- [ ] It is listed which branches and tags of `origin` hold lab numbers, in file contents, file names
      or commit messages.
- [ ] Those branches and tags are rewritten, or deleted if no longer needed, and force pushed.
- [ ] A search of every remaining branch and tag of a fresh clone finds no real lab number.
- [ ] Releases, their attached files, and pull requests on GitHub are checked for lab numbers.
- [ ] GitHub support is asked to remove cached views of the old commits.
- [ ] Commit ids written in docs, tickets and pins to this repository still resolve or are updated.
- [ ] Old local clones are replaced, so that the old history is not pushed again.
