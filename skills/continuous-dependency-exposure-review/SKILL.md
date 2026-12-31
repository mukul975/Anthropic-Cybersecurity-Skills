---
name: continuous-dependency-exposure-review
description: Continuously review dependency exposure in a repository, verify reachability and deployed versions, and map findings to NIST controls. Use for recurring dependency vulnerability review of systems you are authorized to assess.
domain: cybersecurity
subdomain: vulnerability-management
tags: [dependencies, vulnerability-management, dependabot, supply-chain]
version: "1.0"
author: valuedge-app
license: Apache-2.0
---

# Continuous Dependency Exposure Review

## Overview

Recurring review of dependency exposure: what is installed, what is vulnerable, what is actually reachable and deployed, and what to fix first.

## Workflow

1. Inventory manifests and lockfiles; collect alerts with `gh` (Dependabot) and ecosystem tools such as `npm audit`.
2. For each finding, verify the affected version is present, reachable from deployed code paths, and deployed in production.
3. Prioritize by severity, reachability, and exposure; separate confirmed exposure from theoretical alerts.
4. Propose minimal upgrades or mitigations and re-check after changes.

## Framework Mapping

- NIST CSF 2.0: ID.RA (Risk Assessment), ID.SC (Supply Chain Risk Management), PR.PS (Platform Security).

## Legal and Authorization

Only assess repositories and systems you own or are explicitly authorized to test. Do not exploit vulnerabilities; report and remediate.
