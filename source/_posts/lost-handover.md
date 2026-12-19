---
title: "丢失的交接单"
date: "2026-12-10"
slug: "lost-handover"
cover: traffic-two
categories: ["个人手记", "训练", "Misc"]
tags: ["CTF", "流量分析", "Wireshark", "文件恢复"]
description: "20 条 TCP 会话里，最大的一条传了个 .dat。真正让我认出交接单的，是另一条里一个眼熟的文件头。"
---

<a href="/materials/lost-handover/traffic_02_lost_handover.pcap" download="traffic_02_lost_handover.pcap">下载原题附件 · traffic_02_lost_handover.pcap</a>

流量分析练习第二题，是一道模拟题。题目说公司同步完数据，丢了一份交接记录，给我的就是当时的 traffic_02_lost_handover.pcap。上一题总共两个包，这题打开有 270 个。

## 1. 先缩小一下范围

常规的步骤————>看协议分级

[![协议统计，TCP 194 个包，HTTP 是它下面的一层](/materials/lost-handover/protocols.webp)](/materials/lost-handover/protocols.webp)

我要找的是别人传过的一份文件，既然这里已经认出了 HTTP，我就想先看看服务器到底给谁发了什么。去「统计 → 会话」，点 TCP，这样一次看的是一整条连接，270 个包一下就好找多了。

[![TCP 会话表，最后两行是 Stream 9 和 Stream 6](/materials/lost-handover/conversations.webp)](/materials/lost-handover/conversations.webp)

看上图的「分组」和「字节」两列。尤其是「字节」这一列，我们发现有两条 TCP 会话格外大，非常可疑（一个约 2 kB，一个约 5 kB）。

## 2. 最大的那条传了什么

我按提示先看 Stream 9。它从 assets.intra.local 拿了个叫 asset_8071.dat 的文件。服务器回了 200 OK，正文 3100 字节。前面会话表里的 5 kB 算的是整条连接来回的流量，所以两个大小对不上很正常。

打开正文是一堆读不通的数据，类型写着 application/octet-stream，这只能告诉我服务器按二进制文件发了它。文件名和内容暂时都看不出跟交接单有什么关系。

## 3. PK

Stream 6 拿到的是 asset_5924.dat，还是一样的后缀，这次正文只有 639 字节。当时打开后按 ASCII 码显示，开头就看到了 PK，我第一反应就是 ZIP。到这里基本锁定 flag 在哪个文件里了。

下面是我当时留的十六进制截图。红的是请求，蓝的是响应。蓝色一开始还有 HTTP 响应头，往后找到 **0d0a0d0a**，响应头在这里结束，紧跟着的 **50 4b 03 04** 才是文件的开头。

[![Stream 6 的十六进制数据，蓝色响应头后的正文以 504b0304 开始](/materials/lost-handover/stream-six.webp)](/materials/lost-handover/stream-six.webp)

## 4. 把交接单拿出来

直接导出 HTTP 对象 asset_5924.dat，然后用 7-Zip 解压。

包里有三个文本，我先关心名字跟题目最贴的那个。最后 flag 就在 **handover/shift-report.txt** 里，内容是 **CTF{recover_the_real_transfer_2026}**。
