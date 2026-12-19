---
title: "面具"
cover: "alan-walker"
date: "2026-12-02"
slug: "mianju"
categories: ["个人手记", "训练", "Misc"]
tags: ["CTF", "磁盘取证", "NTFS"]
description: "看到了两个叫 key_part 的文件夹，那 flag 到底藏在哪一行？"
---

这次做的是 CTF² 的《面具下的flag》直接从vmdk开始，这道题其实很简单就是一个磁盘取证加两个解密，重点是记一下指令

[下载原题附件 mianju.zip](/materials/mianju/mianju.zip)（约 594 KiB）。解压后先看到一张 mianju.jpg，图片里藏着 flag.vmdk。下面从拿到这个磁盘镜像开始记。

## 1. VMDK

先给这题建个文件夹，把桌面上的附件复制一份进来。下面几行在 Kali 的同一个终端里敲。

<kbd>`mkdir -p ~/ctf/mianju && cd ~/ctf/mianju`</kbd>

![我的笔记：拆开看 mkdir、-p、家目录、双与号和 cd](/materials/mianju/photo-make-directory.jpg)

<kbd>`cp ~/Desktop/flag.vmdk .`</kbd>



<kbd>`pwd && ls -l flag.vmdk`</kbd>

![我的笔记：复制桌面的镜像，用 pwd 和 ls 查看位置和大小](/materials/mianju/photo-copy-check.jpg)

第一行的 `-p` 会把缺的上级目录一起建好，`&&` 就是左边成功了才做右边。第二行最后那个点要留着，它指的就是我们刚进来的文件夹。第三行先看现在在哪，再看文件有多大。这里显示的时间是文件最后一次修改的时间。

<kbd>`file flag.vmdk`</kbd>

![file：读文件特征，判断它像哪类文件。；flag.vmdk：这次要检查的附件。后缀叫 vmdk 只是一个线索。](/materials/mianju/cmd-04.png)

<kbd>`xxd flag.vmdk | head -n 2`</kbd>

![xxd：把字节排成十六进制，方便看文件头。；flag.vmdk：要读的文件。；|：把左边的输出交给右边。；head：取输出最前面的一段。；-n 2：按行数取，只显示前两行。](/materials/mianju/cmd-05.png)

先让工具认一下文件类型，再自己看开头两个十六进制行。为什么看两次？后缀可以随便改，文件头也能动手脚。这两步给我们一个判断，后面还要看它能不能真的按磁盘镜像读出来。

<kbd>`7z l flag.vmdk`</kbd>

![我的笔记：7z 的子命令，以及漏掉小写 l 时的报错](/materials/mianju/photo-7z-list.jpg)

这行我单独记一下。中间那个是小写字母 **l**，意思是列出里面有什么。如果直接在 <kbd>`7z`</kbd> 后面写文件名，它会把文件名当成要执行的子命令，于是就有了我截图里的 **Unsupported command**。

## 2. 转成 raw，记住分区从哪开始(raw的可读性最强因此转为raw格式)(常规)

<kbd>`qemu-img convert -f vmdk -O raw flag.vmdk flag.raw`</kbd>

![qemu-img：处理磁盘镜像的工具。；convert：选择格式转换。；-f vmdk：输入格式填 vmdk。；-O raw：大写字母 O，指定输出格式 raw。；flag.vmdk：手上这份原文件。；flag.raw：转换后生成的文件，下一步读它。](/materials/mianju/cmd-07.png)

这行从左往右读就好。`-f vmdk` 是说手里的文件是什么格式，`-O raw` 是说要转成什么格式（这个 O 是大写字母）。最后两个名字，前面的是原文件，后面的是要生成的文件。转成 raw 以后，工具可以按扇区直接读这块盘。

<kbd>`ls -lh flag.raw`</kbd>

![ls：列文件信息。；-l：用长格式，能看到文件大小。；-h：把大小换成 K、M 这样的单位，方便读。；flag.raw：只看刚生成的镜像。](/materials/mianju/cmd-08.png)

<kbd>`mmls flag.raw`</kbd>(文件名要用刚刚转过来时取得名字)

![mmls：列出磁盘的分区布局。；flag.raw：刚转好的整盘镜像。找到目标分区，往左对着 Start 那列看，记下起始扇区号。](/materials/mianju/cmd-09.png)

先看看新文件在不在、有多大，再看分区表。找到 NTFS 对应的那行（有时写着 NTFS / exFAT），**记 Start 那一列**。后面工具要靠这个数找到分区的开头。它的单位是扇区，所以这里直接用表里的数。

<kbd>`read -r -p '输入 Start 那列的数字（去掉开头多余的 0）：' start`</kbd>

![read：等你输入一行，再把它存起来。；-r：按原样读输入的反斜杠。；-p：先显示后面引号里的提示，再等你输入。；start：变量名。输入十进制起始扇区号再回车，后面的命令就能用它。](/materials/mianju/cmd-10.png)

回车后输入你看到的数字，再回车一次。如果整列都是 0 就填一个 0。这样下面几行的 `"$start"` 都会用同一个数，省得来回抄。

## 3. 两个 key_part 找到了，那该拿哪行？

<kbd>`fls -o "$start" -r flag.raw | head -n 40`</kbd>

![fls：列出文件系统里的目录项和编号。；-o "$start"：从刚才存的那个扇区开始读分区。；-r：递归往下列，文件夹里的文件也能看到。；flag.raw：要读的镜像。；| head -n 40：把输出交给 head，先看前 40 行。没看到目标就去掉这一段看全。](/materials/mianju/cmd-11.png)

`-o` 后面跟刚才记的起始扇区，`-r` 会把子目录里的东西也列出来。最后只看前 40 行，方便先扫一眼。如果没看到 key_part，就去掉竖线和它右边的部分再看。

![我的 Kali 终端：第二段数据流 41-128-6 在选中的 41-128-1 下一行](/materials/mianju/photo-fls-output.jpg)

把我终端照片里挨着的几行抄出来，顺着文件夹往下看就清楚了。开头的 `+` 表示往里进了一层。

| 左边的编号 | 右边看到的名字 |
| --- | --- |
| 38-144-1 | key_part_one（文件夹） |
| 40-128-1 | ↳ NUL |
| 39-144-1 | key_part_two（文件夹） |
| 41-128-1 | ↳ where_is_flag_part_two.txt |
| 41-128-6 | ↳ where_is_flag_part_two.txt:flag_part_two_is_here.txt |

第一段就拿 NUL 左边的 **40-128-1**。第二段有点绕，我截图里框住的是 **41-128-1**，往下看一行，文件名几乎一样，可冒号后面多了个 **flag_part_two_is_here.txt**（第二段 flag 在这里）。NTFS 允许一个文件另外带一份有名字的数据，这就是备用数据流。上面那行读到的是普通内容，要读冒号后面那份，就得用下面的 **41-128-6**。

## 4. 把这两段提出来看看

<kbd>`icat -o "$start" flag.raw 40-128-1 > part1.txt`</kbd>

![icat：按编号把内容读出来。；-o "$start"：还是从同一个分区开头读。；flag.raw：读取转换后的这块盘。；40-128-1：NUL 左边的编号。要抄文件那行，目录的编号用不上。；> part1.txt：把内容写进当前目录的 part1.txt。有同名文件时会覆盖。](/materials/mianju/cmd-12.png)

<kbd>`icat -o "$start" flag.raw 41-128-6 > part2.txt`</kbd>

![icat：按编号读出指定的数据流。；-o "$start"：目标分区的起始扇区。；flag.raw：和前一行读同一份镜像。；41-128-6：文件名后面还带着冒号和 flag_part_two_is_here.txt 的那行。41-128-1 指向普通内容。；> part2.txt：把这条数据流单独存成 part2.txt。](/materials/mianju/cmd-13.png)

<kbd>`ls -l part1.txt part2.txt`</kbd>

![ls：列出文件信息。；-l：长格式里有字节数，两份的大小都能看到。；part1.txt：第一个要看的文件。；part2.txt：第二个也放在这条命令后面，一次就能对照。](/materials/mianju/cmd-14.png)

<kbd>`file part1.txt part2.txt`</kbd>

![file：根据内容识别文件类型。；part1.txt：先检查第一份。；part2.txt：顺便检查第二份。工具认成文本以后，还得看里面的符号。](/materials/mianju/cmd-15.png)

这里有两个数容易混。`"$start"` 告诉工具去哪个分区，后面那串带短横线的编号才告诉它读哪一份内容。`>` 会把读出来的东西写进右边的文件，所以两个 txt 会自己生成（有同名文件就会覆盖）。先看大小，免得提出来个空文件还在猜它是什么加密。

<kbd>`head -c 120 part1.txt; echo`</kbd>

![head：截取文件开头。；-c 120：按字节数取，最多看 120 字节。；part1.txt：先看第一段的加减号和尖括号。；;：前一条结束后，再执行后面一条。；echo：单独输出一个换行，下一行提示符就不会黏在内容后面。](/materials/mianju/cmd-16.png)

<kbd>`head -c 120 part2.txt; echo`</kbd>

![head：读文件开头。；-c 120：最多读 120 个字节，够先认一眼。；part2.txt：换成第二份，留意重复的 Ook 和后面的标点。；;：接着执行右边这条命令。；echo：换一行，方便看输出的结尾。](/materials/mianju/cmd-17.png)

先各看开头 120 个字节。后面跟着的 <kbd>`echo`</kbd> 就是让终端换一行，省得提示符贴在最后一个字符上。

## 5. 一个是 BF，一个是 Ook

第一份一眼看过去全是加减号、尖括号和方括号。第二份就更好认了，一直在重复 Ook，变来变去的是后面的句号、问号和感叹号。我笔记里把它们记成了“加密”，其实这两段都是能运行的小程序。要看的是运行以后它们打印了什么。

<kbd>`cat part1.txt`</kbd>

![cat：把文件的完整内容打印到终端。；part1.txt：复制这份的全部输出，放进 Brainfuck 解释器。开头的 120 字节不够。](/materials/mianju/cmd-18.png)

把第一份**完整的内容**复制到 Brainfuck 解释器里，点 **Execute**。刚才看的 120 个字节只够认类型，复制的时候要拿全。第一段输出是 **flag{N7F5_AD5**，还缺右边的括号。[Brainfuck 解释器](https://www.dcode.fr/brainfuck-language)

<kbd>`cat part2.txt`</kbd>

![cat：打印整个文件。；part2.txt：把第二份的完整输出放进 Ook! 解释器，再把结果接在第一段后面。](/materials/mianju/cmd-19.png)

第二份同样复制完整，放进 Ook! 解释器点 **Execute**，输出 **_i5_funny!}**。这下括号也对上了。按照 one、two 的顺序接起来，中间那个下划线本来就在第二段开头，直接拼就好。[Ook! 解释器](https://www.dcode.fr/ook-language)

**flag{N7F5_AD5_i5_funny!}**

回头再看答案，N7F5 像 NTFS，AD5 像 ADS，刚好就是这题藏第二段用的东西。下次再看到文件名后面多出一个冒号，我知道要多看一行了。

题库入口和同名旧题的复盘放在这里。旧题的附件从一张 JPG 开始，这篇是从我笔记里的 VMDK 接着往下做的。[CTF² 题库](https://ctf2.dasctf.com/dashboard/practice) · [旧题解码记录](https://githubwyb.github.io/bookPages/docs/ctf/buuctf/misc/面具下的flag/)

封面是 Alan Walker 接受 Dance-Charts 采访时的照片，由 Maximilian Wild 拍摄，本站转为 WebP 展示。[照片原页](https://commons.wikimedia.org/wiki/File:Alan_Walker.jpg) · [CC BY-SA 4.0](https://creativecommons.org/licenses/by-sa/4.0/)
