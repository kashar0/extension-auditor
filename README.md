# The Extension Auditor

Chrome extensions can be sold, hijacked, or updated silently to do things they never did before. Most people have no idea when this happens. The Extension Auditor watches every extension installed in your browser and tells you the moment something changes or starts behaving strangely.

## Why this matters

There have been many real cases where popular extensions were bought by shady companies, quietly updated to inject ads or steal data, and users had no warning. This extension exists to give you that warning.

## What it watches for

It monitors network requests made by your extensions so you can see if one suddenly starts phoning home to an unexpected server. It tracks permission changes so you know if an extension quietly gained access to something it did not have before. It also watches for ownership changes, which is one of the earliest signs that a trusted extension has been taken over.

## How to install

Clone or download this repo, open Chrome and go to chrome://extensions, turn on Developer Mode, click Load unpacked, and select this folder. Once installed, click the icon to open the security dashboard where you can see all your extensions and their current status.

## Permissions it uses

It needs the management permission to read information about your installed extensions. It uses webRequest to intercept network calls, storage to keep audit logs, alarms for scheduled checks, and notifications to alert you when something needs your attention.

## Built with

Manifest V3, modular ES6 JavaScript, and Chrome's webRequest, management, storage, alarms, and notifications APIs.
