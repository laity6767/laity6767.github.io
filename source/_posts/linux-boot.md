---
title: "从按下电源键开始，读懂 Linux 启动过程"
date: "2026-11-16"
slug: "linux-boot"
categories: ["学习资料"]
tags: ["Linux", "systemd"]
description: "跟着一条启动日志，串起固件、引导器、内核与 systemd 之间的接力。"
cover: "server"
---

## 机器醒来之后

按下电源键，最先工作的通常是主板固件。以常见的 UEFI 安装为例，固件完成基础硬件初始化，再根据启动项找到 EFI 系统分区里的可执行文件。此时桌面环境和日常使用的 shell 都还没有运行。

## 从引导器到根文件系统

引导器将内核与初始内存文件系统交给机器。内核接手后初始化设备，早期用户空间加载访问磁盘所需的模块，找到真正的根文件系统，再移交控制权。不同发行版在这个阶段的配置会有差异。

## 读一遍本次启动日志

使用 <kbd>`journalctl -b -k`</kbd> 可以只看本次启动的内核消息。再运行 <kbd>`systemd-analyze time`</kbd>，观察机器把时间花在了哪些阶段。<kbd>`systemd-analyze critical-chain`</kbd> 展示关键依赖链，适合区分某个服务启动很久，还是它确实拖慢了进入桌面的时间。
