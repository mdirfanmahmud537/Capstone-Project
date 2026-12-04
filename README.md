# Banking Transaction Management System

A 1,538-line C console application built for the SE 133 Software Development Capstone, built to the course spec.

## Overview

Implements the supplied SRS (FR1–FR24 and NFR1–NFR6): login/authentication with Admin, Staff and Customer roles, account management, transactions, search, balance/statement/history, reports, sorting, low-balance alerts, backup/restore, persistent text-file storage, and action logging with logout.

Storage files are human-readable text/CSV-style files separated by `|`.

## Build and run

```sh
gcc banking-transaction-management-system.c -o banking
./banking
```

## Tech

C (standard library only) — no external dependencies.
