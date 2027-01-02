#!/bin/sh
# Copyright (c) 2025 Joegen Baclor
# SPDX-License-Identifier: MPL-2.0
#
# Runs the case [full_folder] of iora_test_service_heartbeat with a file system of 4 KB below
# from-service. Mounting it needs a user name space. Ends with 77 where the host forbids that.
set -u
program=$1
unshare -Urm true 2>/dev/null || { echo "no user name space: skipped"; exit 77; }

IORA_FULL_FOLDER=$(mktemp -d /tmp/iora_full_folder_XXXXXX) || exit 1
export IORA_FULL_FOLDER
trap 'rm -rf "$IORA_FULL_FOLDER"' EXIT
mkdir "$IORA_FULL_FOLDER/from-service" || exit 1

unshare -Urm sh -c '
  mount -t tmpfs -o size=4k tmpfs "$IORA_FULL_FOLDER/from-service" || { echo "no mount: skipped"; exit 77; }
  exec "$1" "[full_folder]" -w NoTests' sh "$program"
