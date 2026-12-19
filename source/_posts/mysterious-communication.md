---
title: "神秘通信"
date: "2026-12-09"
slug: "mysterious-communication"
cover: traffic-one
categories: ["个人手记", "训练", "Misc"]
tags: ["CTF", "流量分析", "Wireshark", "CyberChef"]
description: "解密出一段可读文本一段不可读文本该怎么做"
---

<a href="/materials/mysterious-communication/traffic_analysis_01.pcap" download="traffic_analysis_01.pcap">下载原题附件 · traffic_analysis_01.pcap</a>

流量分析练习第一题。拿 Wireshark 打开 traffic_analysis_01.pcap，列表里就两行。这下倒是省事了，两个包都看一下就行。

[![Wireshark 打开抓包后，列表里只有两条 HTTP 请求](/materials/mysterious-communication/two-packets.webp)](/materials/mysterious-communication/two-packets.webp)

## 1. 两个包各自传了什么

先看发往 /payload 的那条。得到一段密码下面这串末尾有两个等号，基本锁定Base64。

[![发往 /payload 的请求，正文里有一串以两个等号结尾的数据](/materials/mysterious-communication/payload.webp)](/materials/mysterious-communication/payload.webp)

另一条发往 /handshake，意思是握手。两条请求的目标都是 192.168.1.9，这条的正文只有 8 个字符。单独看没什么，跟刚才那条放一起就有个问题了，同一个地方为什么要分别收这两样东西？

[![发往 /handshake 的请求，正文为 a29zb3Zv](/materials/mysterious-communication/handshake.webp)](/materials/mysterious-communication/handshake.webp)

我把两串抄到一起，长的是 KDs1FARcG1xHG0cBDDALXwQwAFwKEg==，短的是 a29zb3Zv。这里我先挑了长的，因为它看起来比较像能装下一个 flag。

[![我记下来的两段原文，第一行是 payload，第二行是 handshake](/materials/mysterious-communication/both-strings.webp)](/materials/mysterious-communication/both-strings.webp)

## 2. 长的解不出来，短的呢？

长串过了一次 Base64，出来几个符号、一个 0，中间还有显示不出来的东西。我第一反应是换表base64但是其实也不确定，能确定的只有一件事，解出来的这些字节直接当文字读不通。至于换表，当时确实没找到依据。

AI 提醒我先把短的也解一下用的也是base64这次出来的是 **kosovo**。看图就能看出区别，上面零零散散几个符号是长串的结果，最下面六个连起来的字母是短串的结果。

[![解码后的对比，长串显示成零散符号，短串得到 kosovo](/materials/mysterious-communication/decoded.webp)](/materials/mysterious-communication/decoded.webp)

## 3. 六个字母怎么用

到这里就回到了开头提出的当我们得到一段可读一段不可读文本时该想到什么————>XOR异或。对应的不可读的是密文可读的是密钥于是我在 CyberChef 的输入框里放**原来的长串**，第一步选 **From Base64** 拿到刚才那些字节，第二步选 **XOR**，Key 填 kosovo，格式选 **UTF8**，Scheme 选 **Standard**。

想知道 XOR 到底怎么算的，可以看这篇 [MDN《按位异或（^）》](https://developer.mozilla.org/zh-CN/docs/Web/JavaScript/Reference/Operators/Bitwise_XOR)，里面有真值表和二进制的例子。

[![CyberChef 的配方、输入和解出的 flag](/materials/mysterious-communication/cyberchef.webp)](/materials/mysterious-communication/cyberchef.webp)

最后得到 **CTF{r3p34t1ng_x0r_k3y}**
