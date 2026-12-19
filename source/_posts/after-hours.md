---
title: "消失的夜间巡检记录（待修改）"
date: "2026-12-19"
slug: "after-hours"
cover: traffic-four
categories: ["个人手记", "训练", "Misc"]
tags: ["CTF", "Misc", "流量分析", "Wireshark", "ICMP", "Base64"]
description: "明明写着一共 12 段，去完重怎么还剩 13 行？我把第 11 段的两行对到最后才看出来。"
---

<a href="/materials/after-hours/traffic_04_after_hours.pcap" download="traffic_04_after_hours.pcap">下载原题附件 · traffic_04_after_hours.pcap</a>

流量分析练习第四题。[上次](/posts/shift-archive/)丢了值班档案，这次公司做完夜间网络巡检，巡检记录又没了。

## 1. 这个 PNG 能打开吗

常规操作，先用 Wireshark 看一下 HTTP 请求。

<kbd>`http.request`</kbd>

里面有个 /static/report-preview.png，报告预览图，光看这个名字我就觉得挺像。点「文件 → 导出对象 → HTTP」，把 report-preview.png 跟原题放到同一个文件夹，在这里打开终端。

<kbd>`file report-preview.png`</kbd>

<kbd>`xxd -g 1 -l 32 report-preview.png`</kbd>

又是 data。但是看开头的 `89 50 4e 47 0d 0a 1a 0a`，这不就是 PNG 的文件头吗？

再往后看 8 个字节就对不上了。正常 PNG 的第一个数据块是 IHDR，前面 4 个字节写着它的数据长度 13，连起来应该是 `00 00 00 0d 49 48 44 52`。这题给的是 `92 45 05 af 7c 51 84 f6`。

<kbd>`wc -c report-preview.png`</kbd>

<kbd>`binwalk -e report-preview.png`</kbd>

整个文件只有 248 字节，binwalk 也没找到别的文件。那把开头 8 个字节去掉再看一下。

<kbd>`tail -c +9 report-preview.png > payload.bin`</kbd>

<kbd>`file payload.bin`</kbd>

<kbd>`strings -n 5 payload.bin`</kbd>

[![查看文件头、统计大小、跳过 PNG 签名和检查可打印字符的指令拆解](/materials/after-hours/check-png.png)](/materials/after-hours/check-png.png)

剩下的还是 data，能读出来的只有 `|RV,y`。这几个字符我也看不出什么，先放一放。

## 2. 为什么会去看第 22 个包

<kbd>`icmp`</kbd>

[![Wireshark 里的 ICMP 请求和应答，选中的是第 55 帧](/materials/after-hours/00_icmp_overview_lengths.webp)](/materials/after-hours/00_icmp_overview_lengths.webp)

我当时自己注意到的是这里有好几组一来一回的包，Length 那一列有 56、67、74。那为什么偏偏挑 67 的看？其实光看这张图我也挑不出来。图里我选中的还是第 55 个包，后来在提示下才去对比第 18 个和第 22 个。

这三个包都是从 10.24.6.31 发到 192.0.2.61 的。点开以后看看它们各自带了什么。

| 帧号 | 整帧长度 | 回显请求里带的内容 |
| --- | --- | --- |
| 55 | 56 字节 | `netcheck-8----` |
| 18 | 74 字节 | `abcdefghijklmnopqrstuvwxyzabcdef` |
| 22 | 67 字节 | `HBS/01/12\|QUZURVItSE9VUlM` |

[![第 22 帧的回显请求，下面展开了 ICMP 协议和原始字节](/materials/after-hours/01_wireshark_icmp_payload.webp)](/materials/after-hours/01_wireshark_icmp_payload.webp)

第 22 个包这里有个坑。展开 Internet Control Message Protocol，下面显示的是 HiPerConTracer Trace Service。要是没看到单独的 Data，直接去最下面的 Packet Bytes 看原始字节。也可以在终端里看。

<kbd>`tshark -r traffic_04_after_hours.pcap -Y 'icmp.type == 8' -T fields -e frame.number -e ip.src -e ip.dst -e data.data`</kbd>

最后一列如果是空的，先把第 18、22 帧完整打出来对比一下。看右边的字符就行。

<kbd>`tshark -r traffic_04_after_hours.pcap -Y 'frame.number == 18 || frame.number == 22' -x`</kbd>

看到 **HBS/01/12** 我就想到了上一题的域名，01 会不会是第一段，12 是总共 12 段？回到 Wireshark，照着第 22 帧的长度筛一下。

<kbd>`icmp.type == 8 && frame.len == 67`</kbd>

[![拆开看 ICMP 请求过滤、帧号、地址、数据字段和原始字节](/materials/after-hours/read-icmp.png)](/materials/after-hours/read-icmp.png)

果然后面还有 HBS/04/12、HBS/12/12。这里的 67 是看完这几个包以后才用上的。更要注意的是，第一段后面直接跟了第四段，照着抓包顺序抄就乱了。

## 3. 一共 12 段，去重后怎么还有 13 行

<kbd>`strings -a traffic_04_after_hours.pcap | grep 'HBS/'`</kbd>

[![直接扫描 PCAP 得到的 HBS 分段，编号重复而且顺序打乱了](/materials/after-hours/02_strings_grep_duplicates.png)](/materials/after-hours/02_strings_grep_duplicates.png)

怎么每段都有两份？因为我这条指令扫的是整个抓包，前面在 Wireshark 里筛过的条件在这里可不管用。请求发了一份，应答又把同样的内容带回来了。

<kbd>`strings -a traffic_04_after_hours.pcap | grep 'HBS/' | sort -u`</kbd>

去完重还剩 13 行。单独把第 11 段的两行拎出来就看得很清楚了。

`HBS/11/12|VfZWNob19mcmFnb)v`

`HBS/11/12|VfZWNob19mcmFnb*v`

我一直在对前面的编号，结果一个结尾是 `)v`，另一个是 `*v`。扫描整个文件的时候，后面刚好还有能显示出来的字符，跟着一起被读出来了。两行的内容确实不一样，当然去不掉。

那该留到哪？拿第 22 帧算一下。整帧 67 字节，去掉以太网头 14 字节、IPv4 头 20 字节和 ICMP 回显头 8 字节，剩下 **25 字节**。这题每段都是能直接显示的 ASCII 字符，所以保留每行前 25 个字符就够了。

<kbd>`strings -a traffic_04_after_hours.pcap | grep 'HBS/' | cut -c1-25 | sort -u > fragments.txt`</kbd>

<kbd>`wc -l fragments.txt`</kbd>

[![扫描 HBS、截取前 25 个字符、去重和统计行数的指令拆解](/materials/after-hours/trim.png)](/materials/after-hours/trim.png)

这下正好 12 行，01 到 12 各有一份。

## 4. 两次取第二列，取的是同一个东西吗

我当时是手动把竖线后面的内容拼到一起，存进了一个叫 flag 的文件里。

[![手动按编号拼好的 Base64 文本，保存在本地的 flag 文件中](/materials/after-hours/03_manual_base64_assembly.webp)](/materials/after-hours/03_manual_base64_assembly.webp)

后来整理的时候又按下面这行做了一遍。还是拿第一段 `HBS/01/12|QUZURVItSE9VUlM` 举例。

<kbd>`sort -t '/' -k2,2n fragments.txt | awk -F '|' '{printf "%s",$2}' > encoded.txt`</kbd>

先按斜杠分，第二列是 **01**，拿它排顺序。再按竖线分，第二列就变成了 **QUZURVItSE9VUlM**，这才是要拼的内容。

一段 25 个字符，前面的 `HBS/01/12|` 占了 10 个，还剩 15 个。Base64 每 4 个字符一组，第一段分完 3 组还剩 3 个字符，得拿下一段的第一个字符来凑齐第 4 组。所以这次先把 12 段都拼完，再一起解码。

<kbd>`base64 -d encoded.txt > result.txt`</kbd>

<kbd>`cat result.txt`</kbd>

[![按分段编号排序、拼接竖线后的文本，再用 Base64 解码](/materials/after-hours/join.png)](/materials/after-hours/join.png)

[![上面是第 11 段重复的两行，下面是手动拼接后解码得到的巡检记录](/materials/after-hours/04_sort_and_decoded_flag.webp)](/materials/after-hours/04_sort_and_decoded_flag.webp)

图里解的是我手动拼的 flag，上面那套指令解的是 encoded.txt。两边第一行都是 **AFTER-HOURS NETWORK CHECK / RACK 4**，最后一行就是 flag。

**CTF{reassemble_the_echo_fragments_2026}**

这题算提示辅助完成。HTTP 里的预览图和 ICMP 里那几组重复的包是我自己注意到的，具体看哪一帧、怎么批量提取和拼起来还得靠提示。下次自己重做，先试试不用手抄这 12 段。
