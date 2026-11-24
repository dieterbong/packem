#!/bin/bash
#
# This script builds the derived artifacts from the specification content
#

SCRIPTDIR="$( cd "$(dirname "$0")" || exit 1 ; pwd -P )"
export SCRIPTDIR

#
# Check the exit code of the command run as an argument and exit the script
# if it is nonzero.
#
exitOnError() {
    "$@"
    local status=$?
    if [ $status -ne 0 ]; then
        echo "Error $status: $1" >&2
        exit $status
    fi
}

exitOnError cd "${SCRIPTDIR}"
exitOnError kdrfc -h -t packem-spec.md
exitOnError xml2rfc --pdf packem-spec.xml
