---
title: "新宿决战（待修改版）"
cover: shinjuku
date: "2026-12-04"
slug: "shinjuku"
categories: ["个人手记", "校赛", "Misc"]
tags: ["CTF", "隐写", "NTFS"]
description: "一个 TXT、一张图、一首歌。我以为又要打开 QSSTV 了，结果这次要用的是原来的 MP3。"
---

## 1. TXT 最后一行到底写了什么

解开 ku_xia_.zip，有三个东西，第 222 话《预兆》.txt、Gokumonkyo.jpg，还有一首雨爱DJ版.mp3。我先看 TXT，前面是能正常读的剧情，拖到最后像是多了一行空白。这行到底是空的，还是有东西我看不见？

<kbd>`cd ~/桌面/新宿决战`</kbd>

![cd：进入指定的文件夹。 ~：当前用户的家目录，我的 Kali 里是 /home/kali。 /桌面/新宿决战：我放题目文件的位置，后面的相对路径都从这里算。](/materials/shinjuku/cmd-cd.png)

<kbd>`sed -n '$l' '第 222 话《预兆》.txt'`</kbd>

![sed：逐行处理文本。 -n：关闭自动打印，只显示我点名要看的内容。 $：在这条 sed 指令里选最后一行。 l：小写字母 L，把 Tab 和行尾标记显示出来。 单引号：第一对把 $l 原样交给 sed，第二对把带空格的文件名当作一个参数。](/materials/shinjuku/cmd-sed.png)

这里我第一次就踩了个坑。终端里看到的 `\t` 是一个 Tab 的显示方式，最右边的 `$` 标的是行尾。直接把整行复制进 CyberChef，会把那些用来显示的符号也复制进去。最省事的做法是打开原始 TXT，只选最后那一串真正的空格和 Tab，连换行一起选进去也要删掉换行。

我在 CyberChef 里这样做。前两项都用 **Find / Replace**，打开 **Regex** 和 **Global match**。

| 找什么 | 换成什么 | 为什么 |
| --- | --- | --- |
| `\t` | `1` | 每遇到一个真正的 Tab，就记一位 1。 |
| `\x20` | `0` | 普通空格记一位 0。这时应该只剩一长串 0 和 1。 |
| `([01]{8})(?=[01])` | `$1` 后再按一下空格 | 每数到 8 位，就在这一组后面加个分隔，最后一组除外。 |

![我的 CyberChef 截图，第一项把显示出来的反斜杠和 t 替换为 1](/materials/shinjuku/step-1.webp)

![第二张截图，左边是替换配方，右边是输入和输出](/materials/shinjuku/step-2.webp)

我当时截图里第一项选的是 **Simple string**，因为输入框里已经是能看见的反斜杠和字母 t。上面表格写的是直接处理原文件的办法，照着做的时候要分清楚自己复制的是哪一种。

最后加 **From Binary**，分隔符选 **Space**，每组 **8** 位。一共 152 位，刚好能读出 19 个字符。右边出来的是 **Password_is_Mukagen**。所以真的要输的只有 **Mukagen**，开头 M 大写。

![我的 CyberChef 结果，From Binary 每组 8 位，输出 Password_is_Mukagen](/materials/shinjuku/step-3.webp)

## 2. 图片里有个包，那首歌又是干嘛的

<kbd>`binwalk "Gokumonkyo.jpg"`</kbd>

![binwalk：扫描字节里的文件特征，列出命中位置。 Gokumonkyo.jpg：要检查的图。这一题在 JPEG 后面认出了 ZIP。](/materials/shinjuku/cmd-scan.png)

<kbd>`binwalk -e "Gokumonkyo.jpg"`</kbd>

![binwalk：还是扫描这张图，这次要把找到的内容取出来。 -e：按匹配到的类型提取。这是我这版 Kali 的写法。 Gokumonkyo.jpg：输入文件。提取目录里能看到 Gokumonkyo.hc。](/materials/shinjuku/cmd-extract.png)

扫描时除了 JPEG 还出现了 ZIP，提取以后拿到 **Gokumonkyo.hc**。我当时想，既然是上锁的，为什么 010 还能打开？后来才想明白，010 能显示这个文件的字节，至于里面有什么文件，得解锁之后才能看到。

![我的题目文件夹，原来的图、TXT、MP3 和新生成的提取目录都在这里](/materials/shinjuku/step-4.webp)

上一题《moshi_moshi》用过 QSSTV，所以我看到 MP3 第一反应还是去听它。但这次手上已经有一串密码和一个像加密容器的文件了，刚好还剩一首没用上的歌。我就试着把**原始 MP3 整个当作密钥文件**。这里如果换成自己转的 WAV，听着是同一首歌，交给工具的字节已经变了。

## 3. 为什么先有 loop0，后面又来一个 kuxia

<kbd>`sudo losetup --find --show --read-only "./_Gokumonkyo.jpg.extracted/Gokumonkyo.hc"`</kbd>

![sudo：用管理员权限操作设备。 losetup：让一个普通文件可以作为块设备读取。 --find：找一个空闲的 loop 设备。 --show：打印分配到的设备名，我这里是 /dev/loop0。 --read-only：只读连接，保留容器原文件。 ./…/Gokumonkyo.hc：从当前目录进入提取目录，选中里面的容器。](/materials/shinjuku/cmd-loop.png)

我这次输出的是 **/dev/loop0**。这一步只是让系统把 .hc 当成一块盘来读。下面要把刚才拿到的设备名填进去，你电脑上如果是 loop1 就填 loop1。还有前面那个点指当前目录，我有次重开终端后一直找不到文件，原因就是人还在家目录里。

<kbd>`sudo tcplay -m kuxia -d /dev/loop0 -k "./雨爱DJ版.mp3" -p`</kbd>

![sudo tcplay：用管理员权限打开加密卷。 -m kuxia：把解锁后的映射命名为 kuxia。 -d /dev/loop0：容器对应的设备，填上一行实际输出的名字。 -k "./雨爱DJ版.mp3"：用当前目录里这份原始音频作密钥文件。 -p：即使给了密钥文件也提示输密码。出现 Passphrase 时输入 Mukagen。](/materials/shinjuku/cmd-unlock.png)

看到 **Passphrase** 就输入刚刚解出来的 **Mukagen**，输的时候屏幕不会显示字符。回车以后看到截图里那句 **All ok!**，这次才是真的开了。现在解锁出来的设备叫 **/dev/mapper/kuxia**。

![我的终端，先回到题目目录，然后拿到 loop0，输入密码后出现 All ok!](/materials/shinjuku/step-5.webp)

<kbd>`sudo mkdir -p /mnt/kuxia`</kbd>

![sudo mkdir：用管理员权限建目录。 -p：缺上级目录就一起建，目录已存在也可以继续。 /mnt/kuxia：挂载点，之后在这个目录里看卷的内容。](/materials/shinjuku/cmd-mkdir.png)

<kbd>`sudo ntfs-3g -o ro /dev/mapper/kuxia /mnt/kuxia`</kbd>

![sudo ntfs-3g：用 NTFS 驱动挂载解锁后的卷。 -o ro：指定挂载选项，只读。 /dev/mapper/kuxia：左边是已经解锁的设备。 /mnt/kuxia：右边是用来浏览它的目录。](/materials/shinjuku/cmd-mount.png)

<kbd>`ls -la /mnt/kuxia`</kbd>

![ls：列出目录里的名字。 -l：显示详细信息，包括大小和时间。 -a：也显示以点开头的隐藏项。 /mnt/kuxia：只看刚挂载的卷，在这里能看到 zero.txt。](/materials/shinjuku/cmd-ls.png)

现在才可以进 /mnt/kuxia 看文件。除了回收站和系统目录，最值得看的就是 **zero.txt**。截图里最后一列是名字，往左看它有 **2992 字节**。这就有意思了，一个几乎看不到内容的 TXT，为什么有这么大？

![我挂载后列出的文件，最下面一行是 2992 字节的 zero.txt](/materials/shinjuku/step-6.webp)

## 4. zero.txt 下面还有一张图

前面那份 TXT 藏的是空格和 Tab，这份藏的是**零宽字符**。这次有四种，按 U+200C、U+200D、U+202C、U+FEFF 的顺序对应 0、1、2、3，每八个四进制数字拼成一个字符，就会读到 **NTFS隐写**。这几个字是提示，下一步要回头看这个文件在 NTFS 里是怎么存的。

<kbd>`sudo umount /mnt/kuxia`</kbd>

![sudo umount：用管理员权限卸载文件系统，拼作 umount。 /mnt/kuxia：要卸载的挂载点。解锁后的设备映射仍可供下一步读取。](/materials/shinjuku/cmd-umount.png)

<kbd>`sudo ntfsinfo -F /zero.txt /dev/mapper/kuxia`</kbd>

![sudo ntfsinfo：直接读 NTFS 的文件记录，查看它有哪些属性。 -F /zero.txt：大写 F，指定卷内的文件路径，从卷的根目录开始。 /dev/mapper/kuxia：指定要检查的 NTFS 卷。输出中留意每个 $DATA 的名字和大小。](/materials/shinjuku/cmd-info.png)

这里我找的是 **$DATA**。第一次看到的那条没有名字，大小 **2992**，刚好能跟上面文件列表里的数字对上。再往下看还有一条，同样叫 $DATA，但它的名字是 **photo**，大小是 **1,677,860** 字节。平时双击 zero.txt 看到的是第一份内容，第二份也挂在同一个文件名下，所以在目录里翻半天也找不到一张单独的图片。

我后来接着做时又建了一次 loop，留下了下面这张图。如果一直在同一次开机里做，而且 /dev/mapper/kuxia 还在，上面只是卸载了目录，可以接着用原来的映射。

![我回来接着做时的截图，终端重新分配了 loop0](/materials/shinjuku/step-7.webp)

<kbd>`sudo ntfs-3g -o ro,streams_interface=windows /dev/mapper/kuxia /mnt/kuxia`</kbd>

![sudo ntfs-3g：再次挂载同一个 NTFS 卷。 -o：后面跟一组用英文逗号分开的选项。 ro：以只读方式打开。 streams_interface=windows：允许用“文件名:流名”读取某个命名数据流。 /dev/mapper/kuxia：要挂载的设备。 /mnt/kuxia：挂载完成后，从这里访问文件。](/materials/shinjuku/cmd-ads.png)

<kbd>`file '/mnt/kuxia/zero.txt:photo'`</kbd>

![file：根据实际字节判断数据类型。 /mnt/kuxia/zero.txt：卷里这个文件的位置。 :photo：冒号后面跟流名，这次读的是 photo 里的字节。](/materials/shinjuku/cmd-file.png)

这一步才确认 **photo** 究竟是什么。终端报的是 **PNG image data, 1080 x 1513**。名字叫 photo 只是个提示，认出 PNG 靠的是流里的数据。

<kbd>`cp '/mnt/kuxia/zero.txt:photo' ~/桌面/新宿决战/photo.png`</kbd>

![cp：复制数据，先写来源，再写保存位置。 /mnt/kuxia/zero.txt:photo：来源是 zero.txt 名下的 photo 数据流。 ~/桌面/新宿决战/photo.png：目标是题目目录下的普通图片，复制完就能双击打开。](/materials/shinjuku/cmd-cp.png)

回到题目文件夹，双击 **photo.png**，把图往下拉，flag 就在底下。这题最容易漏的是那个冒号。只复制 zero.txt，拿到的还是那 2992 字节的提示。

<details><summary>展开看 photo.png 的实操截图和 flag</summary>

[![我在 Kali 里打开提取出的 photo.png，漫画正下方就是 flag](/materials/shinjuku/photo-result.png)](/materials/shinjuku/photo-result.png)

`Acerix{Fu11_0f_v1gOr,Gojo_sensei}`

v1gOr 里的是大写字母 O，我第一次看成了数字 0。

</details>
