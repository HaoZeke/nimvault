## The shared library reports the version of the package.

import std/[os, strutils]

const Root = currentSourcePath().parentDir.parentDir

doAssert "cstring(Version)" in readFile(Root / "src" / "libnimvault.nim"),
  "libnimvault must share the CLI version"
echo "PASS: the library shares the version of the package"
