---
name: build-driver
description: "Build the iwlwifi driver. Use when: compiling, building, make, build errors, compilation failures."
---

# Build the Driver

## Determine build method

Check if the workspace path contains `vlab`:

- **vlab environment**: `cd ../ && nix-shell --run "make driver -j32"`
- **standalone tree**: `make -j32`

## Prerequisites

- Run `make defconfig-iwlwifi` first if no `.config` exists
