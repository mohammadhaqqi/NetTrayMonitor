#!/bin/sh
# Copyright (c) 2026 Mohammad Haqqi - MIT License
# Build NetTrayMonitor.exe (works on Linux with mono-mcs, or on Windows with csc.exe from .NET Framework 4.x; see README)
set -e
cd "$(dirname "$0")"
mkdir -p build
mcs -codepage:utf8 -target:winexe -platform:x64 -optimize+ -nowarn:414 \
  -out:build/NetTrayMonitor.exe -win32res:res/app.res \
  -r:System.Windows.Forms.dll -r:System.Drawing.dll -r:System.Core.dll -r:Microsoft.CSharp.dll \
  src/*.cs
