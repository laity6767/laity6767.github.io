---
title: "失踪的值班档案"
date: "2026-12-13"
slug: "shift-archive"
cover: traffic-three
categories: ["个人手记", "训练", "Misc"]
tags: ["CTF", "流量分析", "Wireshark", "DNS", "GZIP"]
description: "上一题在 HTTP 里捡了个压缩包，这题我也先把最大的文件导了出来。结果档案拆成了十段，藏在查询的域名里。"
---

<a href="/materials/shift-archive/traffic_03_shift_archive.pcap" download="traffic_03_shift_archive.pcap">下载原题附件 · traffic_03_shift_archive.pcap</a>

流量分析练习第三题。上次公司丢了交接单，这次又把值班档案弄丢了。打开一看，206 个包，比[上一题](/posts/lost-handover/)还少了 64 个。我就想能不能还跟上次一样，直接把文件导出来解压就完事了。

## 1. 这次最大的文件里有什么

先在 Wireshark 上面那一栏输入

<kbd>`http.request`</kbd>

一共 8 条请求。这里面有个 /public/handbook.txt，还有个 /cache/thumbnail.bin。往下看倒数第二条，/api/timetable，题目要找值班档案，这个时间表里会不会有？

[![Wireshark 过滤出的 8 条 HTTP 请求，倒数第二条是 /api/timetable](/materials/shift-archive/http-requests.webp)](/materials/shift-archive/http-requests.webp)

追踪这条流，结果还真有个 shift。看蓝色的最后一行，只写了晚班、12 个工位和上次同步的时间 22:10，档案在哪还是不知道。

[![追踪排班接口，响应里有 evening、12 和 22:10](/materials/shift-archive/timetable.webp)](/materials/shift-archive/timetable.webp)

点「文件 → 导出对象 → HTTP」，其他几个都没到 100 字节，唯独这个 thumbnail.bin 有 1800 字节。那肯定先把它导出来看一下。

[![HTTP 导出对象列表中，thumbnail.bin 的大小是 1800 字节](/materials/shift-archive/http-objects.webp)](/materials/shift-archive/http-objects.webp)

我把它跟原题放在同一个文件夹里，在这个文件夹打开终端。

<kbd>`file thumbnail.bin`</kbd>

输出就一个 data。这个我以前挺容易想多的，其实就是工具没认出来是什么格式。那自己看文件头，顺便看看里面有没有能读懂的东西。

<kbd>`xxd -g 1 -l 64 thumbnail.bin`</kbd>

[![终端里第二次检查显示 data，下面是 thumbnail.bin 的前 64 字节](/materials/shift-archive/thumbnail-header.webp)](/materials/shift-archive/thumbnail-header.webp)

看图里最下面，开头是 `b1 a0 8f 88`，我没认出来。再找找里面有没有连续的可读字符。

<kbd>`strings -n 6 thumbnail.bin`</kbd>

[![拆开看 HTTP 请求过滤、文件类型、前 64 个字节和可打印字符串](/materials/shift-archive/http.png)](/materials/shift-archive/http.png)

只找出来三小串零零散散的字符。再盯着这个文件我也不知道该看什么了，先放一放。

## 2. 谁家域名还带编号啊

这题我也是在提示下做完的。转去看 DNS 的时候，我先在 Wireshark 里输入 <kbd>`dns`</kbd>，看最下面，筛出来 84 个包。

[![Wireshark 初筛得到 84 个 DNS 包，查询和响应交替出现](/materials/shift-archive/dns-pairs.webp)](/materials/shift-archive/dns-pairs.webp)

看前两行，第一行是 query，第二行就多了个 response，左边两个地址也刚好反过来了。先把响应筛掉，只留查询。

<kbd>`dns.flags.response == 0`</kbd>

这里的 0 就表示这条消息是查询。为什么要筛一下？因为响应里也带着刚刚查的域名，等会儿一起抄出来，同一段就会多一份。

剩下 42 条，前面都是 portal.office.test、mail.office.test 这种。

[![筛掉响应后，前面的查询都是常见的办公域名](/materials/shift-archive/dns-queries.webp)](/materials/shift-archive/dns-queries.webp)

往下翻到第 187 帧。上一条还是 docs.office.test，怎么突然就多出来这么长一串？再往下居然还排上号了。

[![第 187 帧开始，查询域名前面出现了从 01 到 10 的连续编号](/materials/shift-archive/dns-parts.webp)](/materials/shift-archive/dns-parts.webp)

图里右边显示不全，拿编号 01 的完整域名拆开看一下。

**01** 是编号，接下来是 **1f8b08000000000002ff25cb4d0ac230**，最后是每一条都有的 **diag-cache.office.test**。

如果只给我这一条，可能我还真看不出来。往下看，前面的数从 01 一直加到 10，中间只出现了 0 到 9 和 a 到 f。前九段都是 32 个字符，最后一段就剩 10 个。把一个文件切成一样长的几段，最后剩多少放多少，不就刚好是这个样子吗？

那我们要的就是每一行第一个点和第二个点之间的东西。

## 3. 明明都显示出来了，怎么还找不到 dns.txt

在 Wireshark 里给刚刚的条件再加一个限制，只看带这个后缀的查询。

<kbd>`dns.flags.response == 0 && dns.qry.name contains "diag-cache.office.test"`</kbd>

这里能看到 10 条。总不能一个个复制然后再删掉前后的域名吧。用 tshark 把刚刚那串过滤条件放到终端里，指定只要域名这一列。

<kbd>`tshark -r traffic_03_shift_archive.pcap -Y 'dns.flags.response == 0 && dns.qry.name contains "diag-cache.office.test"' -T fields -e dns.qry.name > dns.txt`</kbd>

我第一次就漏了最后的 <kbd>`> dns.txt`</kbd>。当时十行都在终端里显示出来了，接着往下做却报错，说打不开 dns.txt。后来才反应过来，我让它把结果显示出来了，文件还没存。补上以后终端反而安静了，去数一下文件里有几行。

<kbd>`wc -l dns.txt`</kbd>

[![拆开看 tshark 的读取、过滤、字段选择、写入文件和统计行数](/materials/shift-archive/extract.png)](/materials/shift-archive/extract.png)

得到 `10 dns.txt`。再跟上面的图对一下，01 到 10 刚好各有一条。

## 4. 把中间那一截拼起来

<kbd>`sort -t '.' -k1,1n dns.txt | awk -F '.' '{printf "%s", $2}' | xxd -r -p > recovered.bin`</kbd>

这行有点长，按竖线拆开看就好。左边先按编号排，中间拿第二列接在一起，右边再把十六进制转回原来的字节。

[![排序、管道、按点取第二列、连续输出和十六进制还原的指令拆解](/materials/shift-archive/join.png)](/materials/shift-archive/join.png)

我一开始没想明白，都拼好了为什么还要转一次？举个例子，第一段开头的 `1f`，在 dns.txt 里占两个位置，一个是字符 1，一个是字符 f。还原到文件里才是一个字节 `1f`。

所以这里还可以顺手算一下，前九段加最后一段，一共是 9 × 32 + 10 = 298 个字符，两个字符还原一个字节，拼好的文件应该有 **149 字节**。

## 5. 上一题是 PK，这次是 1f 8b

<kbd>`file recovered.bin`</kbd>

这次认出来了，显示的是 `gzip compressed data`。回头看第一条域名，编号后面紧跟着的就是 **1f 8b 08**。前两个字节是 GZIP 的标识，08 表示用的是 DEFLATE 压缩。

<kbd>`gzip -dc recovered.bin > extracted`</kbd>

<kbd>`file extracted`</kbd>

<kbd>`cat extracted`</kbd>

[![识别 GZIP、解压到 extracted、确认类型和查看文本的指令拆解](/materials/shift-archive/gzip.png)](/materials/shift-archive/gzip.png)

解压出来是 147 字节的 ASCII 文本。第一行写着 **SHIFT ARCHIVE / DESK 7**，第二行直接告诉我们，交接记录就放在请求的域名里。最后一行就是 flag。

**CTF{follow_the_unusual_dns_labels_2026}**

这题我最想记住的其实是第 187 帧。之前看 DNS，我只会去看查了哪个域名。这十条要是只看后半截，全都是 diag-cache.office.test，偏偏每次变的那一截才是我要找的档案。下次再做一遍，先试试自己把取第二列那行写出来。
