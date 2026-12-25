---
title: "MDK"
slug: 
published: 2026-10-23
draft: false
order: 200
description: "C++ Malware Development Kit for Offensive Security"
image: ""
status: "developing"
tags:
  - adversary-simulation
  - proof-of-concept
  - ransomware-detection
  - redteaming
  - windows
---


<div align="center">

<h1>MDK</h1>
<h3>C++ Malware Development Kit for Offensive Security</h3>

<div style="display: flex; flex-wrap: wrap; justify-content: center; gap: 5px;">

![Version](https://img.shields.io/badge/Version-v0.1.0-blue)
![C++](https://img.shields.io/badge/C%2B%2B-17-00599C)
![Architecture](https://img.shields.io/badge/Arch-x86--64-blue)
![License](https://img.shields.io/github/license/therustymate/MDK)
![Status](https://img.shields.io/badge/Status-Experimental-yellow)

</div>

<div style="display: flex; flex-wrap: wrap; justify-content: center; gap: 5px;">

![GCC](https://img.shields.io/badge/GCC-supported-brightgreen)
![Clang](https://img.shields.io/badge/Clang-supported-brightgreen)
![MinGW-w64](https://img.shields.io/badge/MinGW--w64-supported-brightgreen)
![MSVC](https://img.shields.io/badge/MSVC-unverified-lightgrey)
![Clang-cl](https://img.shields.io/badge/Clang--cl-unverified-lightgrey)

</div>

---

<p>
    <a href="#features">Features</a>
    &nbsp;&nbsp;|&nbsp;&nbsp;
    <a href="#requirements">Requirements</a>
    &nbsp;&nbsp;|&nbsp;&nbsp;
    <a href="#build">Build</a>
    &nbsp;&nbsp;|&nbsp;&nbsp;
    <a href="#references">References</a>
</p>

</div>

## GitHub
::github{repo="therustymate/MDK"}


## Disclaimer
> [!WARNING]
> This project and all associated materials are provided **strictly for authorized red teaming and educational purposes only**.
> 
> **Unauthorized engagements using this project and associated materials are strictly prohibited**. Unauthorized access on devices using this project and associated materials may cause serious legal consequences.


## Features

<details>
<summary><b>Custom CRT</b></summary>

* String CRT Functions
    * `strcat`, `strncat`, `wcscat`, `wcsncat`
    * `strchr`, `strrchr`, `wcschr`, `wcsrchr`
    * `strcmp`, `strncmp`, `wcscmp`, `wcsncmp`
    * `stricmp`, `strnicmp`, `wcsicmp`, `wcsnicmp`
    * `strcpy`, `strncpy`, `wcscpy`, `wcsncpy`
    * `strlen`, `strnlen`, `wcslen`, `wcsnlen`
    * `strstr`, `wcsstr`
    * `tolower`, `toupper`, `towlower`, `towupper`
    * `mbstowcs`, `wcstombs`
* Memory CRT Functions
    * `memchr`, `memcmp`, `memcpy`, `memmove`, `memset`

</details>

<details>
<summary><b>Obfuscation</b></summary>

* String Obfuscation Macros
    * PRNG-based XOR Narrow/Wide String Obfuscation

</details>

<details>
<summary><b>Windows</b></summary>

* Wintypes
    * Full PEB Structure (Partial Forward Declaration)
    * Full TEB Structure (Partial Forward Declaration)
    * Others
* WinAPI
    * Custom `GetModuleHandleW` and `GetModuleHandleA`
    * Custom `GetProcAddress`

</details>


## Requirements
- **Architecture:** x86-64 (AMD64)
- **Language Standard:** C++17 or later
- **Compiler:** GCC, Clang, or MinGW-w64
- **Operating System:** Windows or Linux (module-dependent)
- **Python:** Python 3.9 or later (required for the build script)

> [!NOTE]
> MDK currently targets the x86-64 architecture.
> x86 (32-bit) and ARM64 are not officially supported.
> MSVC and Clang-cl compatibility has not yet been verified.


## Build
```bash
CXX="[COMPILER]" python3 build.py [-h] [--root ROOT] [--output OUTPUT] [--modules MODULES] [--version VERSION] [--list-modules] [--test]

  -h, --help         show this help message and exit
  --root ROOT
  --output OUTPUT
  --modules MODULES  all or comma-separated module names
  --version VERSION  override the value in VERSION
  --list-modules
  --test             compile test/*.cpp and test/<name>/*.cpp into bin/
```


## References
* [https://cristeigabriela.github.io/bb-viewer/#/types/PEB?ds=phnt&arch=amd64&mode=user](https://cristeigabriela.github.io/bb-viewer/#/types/PEB?ds=phnt&arch=amd64&mode=user)
* [https://cristeigabriela.github.io/bb-viewer/#/types/TEB?ds=phnt&arch=amd64&mode=user](https://cristeigabriela.github.io/bb-viewer/#/types/TEB?ds=phnt&arch=amd64&mode=user)
* [https://ntdoc.m417z.com/peb](https://ntdoc.m417z.com/peb)
* [https://ntdoc.m417z.com/teb](https://ntdoc.m417z.com/teb)
* [https://github.com/AbdouRoumi/Custom-GetModuleHandle](https://github.com/AbdouRoumi/Custom-GetModuleHandle)
* [https://github.com/Speedi13/Custom-GetProcAddress-and-GetModuleHandle-and-more](https://github.com/Speedi13/Custom-GetProcAddress-and-GetModuleHandle-and-more)
* [https://github.com/gharty03/Conti-Ransomware](https://github.com/gharty03/Conti-Ransomware)
* [https://github.com/Snowapril/String-Obfuscator-In-Compile-Time](https://github.com/Snowapril/String-Obfuscator-In-Compile-Time)
* [https://specterops.io/blog/2022/07/20/encrypting-strings-at-compile-time/](https://specterops.io/blog/2022/07/20/encrypting-strings-at-compile-time/)