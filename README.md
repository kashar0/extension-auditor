# The Extension Auditor

Chrome extensions can be sold, hijacked, or silently updated to do things they never used to do. Most users have no idea when this happens. The Extension Auditor watches every extension installed in your browser in real time and alerts you the moment something looks wrong.

## Why this exists

There have been many documented cases of popular Chrome extensions being bought by shady companies, then quietly updated to inject ads, harvest cookies, or send data to new servers. The users who had those extensions trusted them. Nothing warned them. This extension exists to be that warning.

## What it detects

It monitors network traffic made by each of your extensions and scores it against a learned baseline. When an extension that normally only talks to two or three known servers suddenly starts making POST requests to a domain you have never seen before, that gets flagged. Suspicious domain patterns are weighted more heavily than requests to known CDNs and infrastructure.

It tracks permission changes across extension updates. If an extension silently gains access to your clipboard or your browsing history after an update, you will see an alert.

It monitors ownership and publisher metadata so you can know if an extension you have trusted for years has changed hands.

## How the risk scoring works

Every network request made by an extension is scored on a scale from 0 to 10. A request to a new domain that was not in the baseline adds 3 points. If the domain looks suspicious based on pattern matching (unusual TLDs, raw IP addresses, long random subdomains) another 3 points are added. A POST request to a new domain adds 2 more. Large payloads over 50KB (potential data exfiltration) add 2 points. High burst frequency, meaning more than 10 requests to the same domain in 60 seconds, adds another 2. Requests to known safe infrastructure like googleapis.com, cloudflare.com, and github.com get a 2-point deduction.

A maximum score of 3 or above triggers a warning. A score of 7 or above is a danger alert.

## The dashboard

The popup shows a shield that turns yellow for warnings and red for detected threats. Each installed extension is listed with a color-coded status dot, its permission count, number of unique domains it has contacted, and its version. You can disable or re-enable extensions directly from the popup without going to chrome://extensions.

The full dashboard gives you a deeper view including the top domains each extension has contacted, the baseline collection progress, and the full alert history with dismiss controls.

## Baseline collection

When you first install the extension it spends a configurable period learning what normal behavior looks like for each of your extensions. This baseline period is what makes the anomaly detection meaningful. You can monitor baseline collection progress from the popup.

## How to install

Clone or download this repo, open Chrome and go to chrome://extensions, turn on Developer Mode, click Load unpacked, and select this folder. You can also open the options page to configure the baseline collection duration and alert thresholds.

## Permissions

The management permission lets it read metadata about your installed extensions. webRequest lets it intercept and log outgoing network requests. storage is used to keep the traffic logs, baselines, and alert history. alarms runs the scheduled periodic integrity checks. notifications delivers alerts when something needs your attention. The host permission for all URLs is required to intercept requests going to any domain, which is necessary for the network monitoring to work.

## Built with

Manifest V3, modular ES6 JavaScript, and Chrome's webRequest, management, storage, alarms, and notifications APIs.
