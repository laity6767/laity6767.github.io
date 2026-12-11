---
title: "神秘通信"
date: "2026-12-09"
slug: "mysterious-communication"
cover: traffic-one
categories: ["个人手记", "Misc"]
tags: ["CTF", "流量分析", "Wireshark", "CyberChef"]
description: "整个抓包就两个包。我一直盯着长的那串，短的那串解出来刚好六个字母。"
---

流量分析练习第一题。拿 Wireshark 打开 traffic_analysis_01.pcap，列表里就两行。这下倒是省事了，两个包都看一下就行。结果我在长的那串上绕了半天。

[![Wireshark 打开抓包后，列表里只有两条 HTTP 请求](/materials/mysterious-communication/two-packets.webp)](/materials/mysterious-communication/two-packets.webp)

## 1. 两个包各自传了什么

先看发往 /payload 的那条。上面几行是 HTTP 告诉我们这次请求的情况，空一行以后才是它实际发的东西。下面这串末尾有两个等号，我第一反应就是先试一下 Base64。

[![发往 /payload 的请求，正文里有一串以两个等号结尾的数据](/materials/mysterious-communication/payload.webp)](/materials/mysterious-communication/payload.webp)

另一条发往 /handshake，意思是握手。两条请求的目标都是 192.168.1.9，这条的正文只有 8 个字符。单独看没什么，跟刚才那条放一起就有个问题了，同一个地方为什么要分别收这两样东西？

[![发往 /handshake 的请求，正文为 a29zb3Zv](/materials/mysterious-communication/handshake.webp)](/materials/mysterious-communication/handshake.webp)

我把两串抄到一起，长的是 KDs1FARcG1xHG0cBDDALXwQwAFwKEg==，短的是 a29zb3Zv。这里我先挑了长的，因为它看起来比较像能装下一个 flag。

[![我记下来的两段原文，第一行是 payload，第二行是 handshake](/materials/mysterious-communication/both-strings.webp)](/materials/mysterious-communication/both-strings.webp)

## 2. 长的解不出来，短的呢？

长串过了一次 Base64，出来几个符号、一个 0，中间还有显示不出来的东西。我当时甚至怀疑是不是换了 Base64 的表。现在再看，我能确定的只有一件事，解出来的这些字节直接当文字读不通。至于换表，当时确实没找到依据。

AI 提醒我先把短的也解一下。这次出来的是 **kosovo**。看图就能看出区别，上面零零散散几个符号是长串的结果，最下面六个连起来的字母是短串的结果。

[![解码后的对比，长串显示成零散符号，短串得到 kosovo](/materials/mysterious-communication/decoded.webp)](/materials/mysterious-communication/decoded.webp)

## 3. 六个字母怎么用

到这里我自己能认出 Base64，但还没想到 XOR。这一步是 AI 提醒的，可以把握手里传的东西当密钥试试。于是我在 CyberChef 的输入框里放**原来的长串**，第一步选 **From Base64** 拿到刚才那些字节，第二步选 **XOR**，Key 填 kosovo，格式选 **UTF8**，Scheme 选 **Standard**。

为什么六个字母就够了？长串解出来的第一个字节跟 k 做异或，第二个跟 o 做，一直用到 kosovo 的最后一个 o。还有数据就从 k 开始下一轮，这就是循环 XOR。图里右下角是这样处理完的输出。

[![CyberChef 的配方、输入和解出的 flag](/materials/mysterious-communication/cyberchef.webp)](/materials/mysterious-communication/cyberchef.webp)

最后得到 **CTF{r3p34t1ng_x0r_k3y}**。回头看，其实题目一开始就把两段东西分别叫作握手和载荷了。下次再碰到这种只有两个包的题，我会先把两边都读完，再决定长的那串该怎么解。
