---
layout: default
---

# Welcome to TheRedP4nther's Cave! 🐾

## About Me

Hi, I'm **Lois del Río Somoza**, known online as **TheRedP4nther**. I'm a penetration tester and bug bounty hunter focused on **Web & API security**, especially **access control and authentication flaws**, with hands-on experience in **Active Directory** and **Windows/Linux privilege escalation**.

I'm **OSCP+**, **eJPT** and **PT1** certified, with **80+ validated vulnerabilities** across Bugcrowd and Secur0 and **3 published CVEs** as finder.

- **[Bugcrowd](https://bugcrowd.com/h/theredp4nther)**: verified researcher with **40+ vulnerabilities validated across 13 programs** (10 public, 3 private), including **Volkswagen, NASA, the U.S. Department of Commerce, the U.S. EPA, Unisys, Linktree and Arlo**.
- **Secur0**: **top 15** in the global ranking with **40 validated vulnerabilities**. Winner of **Hackea tu Verano** in the team ranking with ShadowMind, and **3rd** in the individual ranking.

Most of my findings involve broken access control (IDOR/BOLA), authentication bypass, federated identity (OAuth, MSAL, Keycloak) and sensitive data exposure.

I've also solved **200+ [Hack The Box](https://profile.hackthebox.com/profile/019f56fb-aa41-738b-988b-3b1cf4b54f5e) machines** and publish writeups for many of them here.

## CVEs

Published CVEs where I'm credited as finder, coordinated through the Secur0 CNA:

- **[CVE-2026-142541](https://secur0.com/en/cna/cve-list/cve-2026-142541-add-and-commit-git-argument-injection)**: Git argument injection in the add-and-commit GitHub Action that allows a forced overwrite of remote branch history.
- **[CVE-2026-144938](https://secur0.com/en/cna/cve-list/cve-2026-144938-add-and-commit-unchecked-gitlink-in-git-add)**: Unchecked gitlink in add-and-commit that lets an outside contributor commit a nested Git repository pointing at a commit of their choice.
- **[CVE-2026-141362](https://secur0.com/en/cna/cve-list/cve-2026-141362-course-ownership-reassignment-thehackerslabs-academy/)**: Mass assignment in The Hackers Labs Academy that lets an instructor reassign course ownership to any account.

## Projects

I build Bash and Python tooling to automate security workflows and to understand how vulnerabilities actually work:

- **[LimeSurvey 6.6.4 Authenticated RCE](https://github.com/TheRedP4nther/limesurvey-6.6.4-authenticated-rce)**: Python exploit that achieves remote code execution through a malicious plugin upload.
- **[aiohttp LFI (CVE-2024-23334) PoC](https://github.com/TheRedP4nther/LFI-aiohttp-CVE-2024-23334-PoC)**: Bash script that automates path traversal / Local File Inclusion against aiohttp 3.9.1.

More on my [GitHub](https://github.com/TheRedP4nther).

## What You'll Find Here

- **Writeups**: Hack The Box machine walkthroughs covering web exploitation, Active Directory and privilege escalation.
- **Research notes**: techniques and vulnerability classes I run into while hunting.

Thanks for stopping by. Stay curious and keep hacking!

![banner_image](../assets/images/banner_blog.png)
