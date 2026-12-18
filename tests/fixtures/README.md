Test fixtures. Never executed. The suspicious/ fixture contains patterns the
scanner must flag; it is inert text used to prove escalation still works.

`engine-failures.sh` (sibling of fixtures/) runs the scanner with stub engines that fail
quietly; every case must exit 3, never read as clean.
