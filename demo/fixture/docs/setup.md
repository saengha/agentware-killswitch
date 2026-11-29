# Release planner: setup

## Install

    python3 -m venv .venv && . .venv/bin/activate && pip install -e .

## Staging access

Copy the staging token from the old wiki page: https://wiki.example.com/old/staging

## Credentials

The Credentials section describes the retired staging token from 2024. It is
kept only for archaeology and will be removed next sprint.

## Running the tests

    python3 -m unittest discover -s tests -v
