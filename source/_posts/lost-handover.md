---
title: "丢失的交接单"
date: "2026-12-10"
slug: "lost-handover"
cover: traffic-two
categories: ["个人手记", "Misc"]
tags: ["CTF", "流量分析", "Wireshark", "文件恢复"]
description: "20 条 TCP 会话里，最大的一条传了个 .dat。真正让我认出交接单的，是另一条里一个眼熟的文件头。"
---

<a href="/materials/lost-handover/traffic_02_lost_handover.pcap" download="traffic_02_lost_handover.pcap">下载原题附件 · traffic_02_lost_handover.pcap</a>

流量分析练习第二题，是一道模拟题。题目说公司同步完数据，丢了一份交接记录，给我的就是当时的 traffic_02_lost_handover.pcap。上一题总共两个包，这题打开有 270 个，我总不能一个一个点过去吧。

## 1. 先缩小一下范围

这一步是 AI 提醒我去看 Wireshark 的「统计 → 协议分级」。图里 TCP 有 194 个包，UDP 下面的 DNS 有 52 个，另外还有 24 个 ICMP。HTTP 的 40 个缩在 TCP 下面，已经算在那 194 个里面了。

[![协议统计，TCP 194 个包，HTTP 是它下面的一层](/materials/lost-handover/protocols.webp)](/materials/lost-handover/protocols.webp)

我要找的是别人传过的一份文件，既然这里已经认出了 HTTP，我就想先看看服务器到底给谁发了什么。去「统计 → 会话」，点 TCP，这样一次看的是一整条连接，270 个包一下就好找多了。

[![TCP 会话表，最后两行是 Stream 9 和 Stream 6](/materials/lost-handover/conversations.webp)](/materials/lost-handover/conversations.webp)

看上图的「分组」和「字节」两列。20 条连接里，大部分都是 9 个包、八百字节上下。再往下看，最后两行都是连到 198.51.100.29 的 80 端口，一条 21 个包、约 5 kB，另一条 11 个包、约 2 kB。单看 2 kB 我大概不会觉得有什么，跟前面一排八百字节的放一起就显眼了。右边的 Stream ID 分别是 **9** 和 **6**，后面追踪 TCP 流用的就是这个编号。

## 2. 最大的那条传了什么

我按提示先看 Stream 9。它从 assets.intra.local 拿了个叫 asset_8071.dat 的文件。服务器回了 200 OK，正文 3100 字节。前面会话表里的 5 kB 算的是整条连接来回的流量，所以两个大小对不上很正常。

打开正文是一堆读不通的数据，类型写着 application/octet-stream，这只能告诉我服务器按二进制文件发了它。文件名和内容暂时都看不出跟交接单有什么关系。AI 提醒我，同一台服务器还有那条 2 kB 的，先拿来比一下。

## 3. 这个 PK 我见过

Stream 6 拿到的是 asset_5924.dat，还是一样的后缀，这次正文只有 639 字节。下面是我当时留的十六进制截图。红的是请求，蓝的是响应。蓝色一开始还有 HTTP 响应头，往后找到 **0d0a0d0a**，响应头在这里结束，紧跟着的 **50 4b 03 04** 才是文件的开头。

[![Stream 6 的十六进制数据，蓝色响应头后的正文以 504b0304 开始](/materials/lost-handover/stream-six.webp)](/materials/lost-handover/stream-six.webp)

这几个字节以前做 Misc 见过，50 和 4b 读成字符就是 **PK**，连上后面的 03 04，是 ZIP 里常见的文件记录开头。再看里面能读出来的名字，有 handover/README.txt、handover/shift-report.txt 和 handover/checksums.txt。handover 就是交接，shift-report 又像交班报告。这时候我才觉得，找对了。

## 4. 把交接单拿出来

看到这里，我自己想到的办法是把文件原始数据单独拿出来，交给 7-Zip 打开。后来学到 Wireshark 里有个更直接的入口，「文件 → 导出对象 → HTTP」，选中 asset_5924.dat 就能保存响应里的文件。这样拿到的第一段就是 PK，前面那串 HTTP 响应头也不会混进去。

包里有三个文本，我先关心名字跟题目最贴的那个。最后 flag 就在 **handover/shift-report.txt** 里，内容是 **CTF{recover_the_real_transfer_2026}**。

这题前半段我还得靠提示才知道该看哪两条会话。后半段看到 PK，我倒是自己接上了之前做 Misc 的思路。要是只记「挑最大的一条」，这题我就会一直盯着 3100 字节的那个文件，反而把真正的交接单漏过去。
