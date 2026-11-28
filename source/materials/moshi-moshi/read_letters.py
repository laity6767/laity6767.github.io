"""从 moshi_moshi 题目的 Stereo.wav 生成左右声道的字形图。"""
import sys
from pathlib import Path

import numpy as np
from PIL import Image
from scipy.io import wavfile
from scipy.ndimage import median_filter

rate, samples = wavfile.read(sys.argv[1])
if samples.ndim != 2 or samples.shape[1] != 2:
    raise SystemExit("请使用原始双声道 Stereo.wav")
out = Path(sys.argv[2])
out.mkdir(parents=True, exist_ok=True)
time = np.arange(len(samples)) / rate
freq = np.fft.fftfreq(len(samples), 1 / rate)
spectrum = np.fft.fft(samples, axis=0)
indices = (np.arange(3.6, 9.6, 0.005) * rate).astype(int)
rows = []
# 这份录音中，构成字形的各行分布在相隔 35 Hz 的载频上。
for carrier in range(2625, 4761, 35):
    band = np.exp(-0.5 * ((freq - carrier) / 10) ** 8)
    signal = np.fft.ifft(spectrum * band[:, None], axis=0)
    baseband = (signal * np.exp(-2j * np.pi * carrier * time[:, None]))[indices]
    # 借助声道差估计相位，再分别读取两个声道，不把文字混在一起。
    difference = baseband[:, 0] - baseband[:, 1]
    phase = np.angle(np.mean(difference ** 2)) / 2
    row = (baseband * np.exp(-1j * phase)).real
    if row.mean() < 0:
        row = -row
    rows.append(row)

for channel, name in enumerate(('left.png', 'right.png')):
    values = median_filter(np.asarray(rows)[:, :, channel], size=(3, 3))
    # 翻转行序，把高频放在图像顶部。
    pixels = (255 * np.clip(values / 110, 0, 1)[::-1]).astype('uint8')
    Image.fromarray(pixels).resize((1200, 250)).save(out / name)
