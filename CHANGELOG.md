# Changelog for keylet

This changelog only documents main changes in post-1.0 releases. For complete changelog, see `git log`.

## Unreleased

* Feature: Add device enumeration (`TKeySign.list_devices()`, `TKeyDevice`) and USB serial number selection
* Breaking: Raise `TKeyMultipleDevicesError` when multiple TKeys are connected instead of selecting the first device
* Fix: Flush Linux serial input buffer on connect (#34)

## v1.0.0

First stable release of keylet, a Python client library and CLI tool for the Tillitis TKey security token.
