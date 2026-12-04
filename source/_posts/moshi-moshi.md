---
title: "moshi_moshi"
date: "2026-11-28"
slug: "moshi-moshi"
categories: ["个人手记", "Misc"]
cover: "moshi-alien"
tags: ["CTF", "音频隐写", "Git"]
description: "从 Git 历史找回录音，用 QSSTV 和双声道频谱解出 moshi_moshi。"
---

打开题目附件，能直接看到的只有一份说明和一条清理日志。题目叫 *moshi_moshi*，像是有人在电话那头说“喂？”，可目录里连一段能播放的声音都没有。我的入口是日志里的这句话：`The voice note was deleted from the working archive.` 它说录音从工作目录里删了。那以前的版本里还有吗？

[下载原始题目附件 moshi_moshi_.zip](/materials/moshi-moshi/moshi_moshi_.zip)（约 5.8 MiB）下面的终端命令按 Kali / Linux 环境写，依次在同一个终端执行。想自己先做一遍的同学，可以在看到密码图前停下来试试

## 1. 先看给了啥(可以用ls -la实现/也可以直接手点开)


#直接在文件内部空白处打开终端就好了省去了换目录的过程

#发现了txt跟git
`先看txt得到信息被删除的提示`
`于是我们想到git能找历史记录的功能`
通过<code style="color: #C4A5FF;">git log --oneline</code>实现查看git历史记录
`(历史记录的实质是不同时期保存的文件的版本)`


#我们得到历史记录(版本记录)：


`e46c4ea maintenance: retire archive after rollback`
`0a42956 capture: retain last overnight transmission`
`4d67600 init: receiver archive`


 `0a42956 版本的提交说明写的是retain last overnight transmission最后一次夜间提交 这个描述很像答案于是我们优先检查他`

`先看 0a42956 版本留下过哪些文件。这样可以从历史取回录音，也能保留当前目录的样子`


#通过<code style="color: #C4A5FF;">git ls-tree -r --name-only 0a42956</code>实现看此版本的文件

![git ls-tree 命令说明](/materials/moshi-moshi/Desktop%20Screenshot%202026.jpeg)

# 看到此版本下的文件
`README.txt`
`recordings/preview.wav`
`recordings/sealed.zip`
`recordings/session.txt`

# 新建一个文件夹将他们全都提出来
<code style="color: #C4A5FF;">mkdir -p recovered</code>
<code style="color: #C4A5FF;">git show 0a42956:recordings/session.txt > recovered/session.txt</code>
<code style="color: #C4A5FF;">git show 0a42956:recordings/preview.wav > recovered/preview.wav</code>
<code style="color: #C4A5FF;">git show 0a42956:recordings/sealed.zip > recovered/sealed.zip</code>

![创建 recovered 文件夹并从 Git 旧版本提取文件的命令说明](/materials/moshi-moshi/git-recover-files.png)

`session.txt 写的是两道孤独的电波短暂交汇。再看 `preview.wav`，它是约 115.2 秒、24000 Hz 的单声道 PCM 录音。结合“电波”的提示，这里可以试试 SSTV（慢扫描电视）：发送端把一幅图逐行变成声音，接收端再按同样`
`的顺序把图画回来`

## 2. 因为音频是wav格式所以推测能用qsstv转于是在 QSSTV 里把声音收成一张图(指令是qsstv）

`第一次打开 QSSTV 时，接收区是一块空白，状态栏显示 `No sync`。这是还没收到同步信号。软件已经打开和录音已经开始解码，是两步`

![我的 QSSTV 截图：Receive 页处于 Auto 模式，状态为 No sync](/materials/moshi-moshi/01-qsstv-ready.png)

`我在文件输入这一步遇到了 `Format not supported`。我们得知QSSTV只接收48000hz的音频于是我们需要利用指令转换`

通过<code style="color: #C4A5FF;">ffmpeg -i recovered/preview.wav -ar 48000 -ac 1 -c:a pcm_s16le -fflags +bitexact recovered/preview_48k.wav</code>实现转换

![FFmpeg 将音频从 24000 Hz 转为 48000 Hz 的命令说明](/materials/moshi-moshi/Desktop%20Screenshot%202026.jpeg)

# 打开慢扫描电视接收软件
`qsstv`

`在我用的 QSSTV 9.5.8 里，进入 Options → Configuration → Sound，把 Input 设成 From file 回到 Receive，模式选 Auto，开始接收时选择 `preview_48k.wav`。图像逐行出现后，最重要的是中间那条白底文字`

![我的 QSSTV 解码截图：接收区出现 COSMIC CALL 卡片和区分大小写的密码](/materials/moshi-moshi/02-qsstv-password.png)

`卡片上写着 `Password (case-sensitive)`，下面是 **`CQ7M-9R2X-4K8N`**。它还直接写了 `Open sealed.zip`，所以很显然这串字符是刚刚zip的密码`


# 解压zip(7z x后接zip）
`7z x recovered/sealed.zip -orecovered/unsealed`

# 核对刚解出来的录音，接下来要分别看它的两个声道
`file recovered/unsealed/Stereo.wav`


`如果用 `unzip` 遇到 `unsupported compression method 99`，可以换用上面的 7-Zip 命令。这份内层 ZIP 使用 AES 加密，读取工具也需要支持它`

## 3. Stereo.wav 要看频率，还要分左右

`解出来 Stereo.wav 的Stereo 是“立体声”的意思。这个名字提示你留意左右两个声道，但光凭文件名，还不能断定里面藏了字`
`所以我们进行一次尝试将他转为频谱图`

通过<code style="color: #C4A5FF;">audacity</code>打开audacity(废话hhh）

![我的 Audacity 截图：同一条 Stereo 音轨内有上下两排波形](/materials/moshi-moshi/03-audacity-wave.png)


# 转换成频谱图

`(剪切旁边那个很多波浪的按键就是)`

![复现图：同一时间段的左、右声道分别显示两段文字](/materials/moshi-moshi/04-spectrum.png)

## 4. 把最容易抄错的三个地方看清(底下基本是废话因为ai的视觉识别能力太拉了所以需要特殊处理但是其实人眼已经能看出答案了)

左声道的 `Sp0tt3d` 里是数字 **0**，后面连着两个小写 **t**。右声道开头是 **`_@_`**，尾部是 **`4n!}`**。背景声音刚好穿过这些笔画，放大原图也不太好数。下面两幅是按这份录音的载频间距做窄带处理后生成的核对图。

![左声道字形：Acerix{Sp0tt3d](/materials/moshi-moshi/left.png)

![右声道字形：_@_Mut5umi4n!}](/materials/moshi-moshi/right.png)

想复现这两幅图，可以把[带注释的 read_letters.py](/materials/moshi-moshi/read_letters.py) 下载到 `relay` 目录。脚本按约 35 Hz 的载频间距逐行读取，利用两个声道的差估计相位，最后把每个声道单独画出来。参数取自这道题


`# 脚本依赖 NumPy、SciPy 和 Pillow。Kali / Debian 可通过系统包安装`
`sudo apt install python3-numpy python3-scipy python3-pil`

`# 第一个参数是原始双声道 WAV，第二个是两张字形图的输出目录`
`python3 read_letters.py recovered/unsealed/Stereo.wav recovered/decoded`


按左、右顺序拼接，得到：

```text
Acerix{Sp0tt3d_@_Mut5umi4n!}
```

回头看，两个 WAV 各自都给了下一步的提示。第一段要等接收器把图逐行画完，密码就在卡片上；第二段的文件名特意叫 **Stereo**，提醒我把左右声道分别看。一旦把它们混成单声道，最容易漏掉的恰好是两段文字的接缝。
