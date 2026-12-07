#!/bin/sh
# @NAME@ (seqfilter package): runs with the newest Python 3.10+ on this system.
for py in python3 python3.13 python3.12 python3.11 python3.10; do
    if command -v "$py" >/dev/null 2>&1 &&
       "$py" -c 'import sys; sys.exit(sys.version_info < (3, 10))' 2>/dev/null; then
        PYTHONPATH=/usr/lib/seqfilter${PYTHONPATH:+:$PYTHONPATH} \
            exec "$py" -c 'import sys; from @MODULE@ import main; sys.exit(main())' "$@"
    fi
done
echo "@NAME@: needs Python 3.10 or newer (install python3.11 or newer)" >&2
exit 2
