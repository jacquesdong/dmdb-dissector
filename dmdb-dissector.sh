#!/usr/bin/env bash

set -e

cd "$(dirname "$0")"

ROOT_DIR=$(pwd)

args=()

while getopts "f:r:" opt; do
  case "$opt" in
    f)
      args+=("-Y" "frame.number == $OPTARG")
      ;;
    r)
      args+=("-r" "$OPTARG")
      ;;
    \?)
      echo "Usage: $0 [-f <frame_number>] [-r <pcap_file>]" >&2
      exit 1
      ;;
  esac
done

shift $((OPTIND - 1))

args+=("-X" "lua_script:${ROOT_DIR}/dmdb-dissector.lua")
args+=("-O" "dmdb")

echo tshark "${args[@]}" "$@" >&2
tshark "${args[@]}" "$@"
