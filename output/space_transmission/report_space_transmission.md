# 🔍 StegXtract Analysis Report

*Generated on: 2026-07-13 00:33:58*

## 📋 Executive Summary
| Metric | Value |
| --- | --- |
| **Target File** | `space_transmission.png` |
| **Full Path** | `C:\Users\shubh\Documents\antigravity\jolly-archimedes\space_transmission.png` |
| **File Size** | 3588 bytes |
| **Verdict** | **🟢 CLEAN** |
| **Findings Count** | 0 |

## 🎯 Findings & Indicators
No suspicious indicators found.

## 📁 File Analysis
| Hash Algorithm | Hex Digest |
| --- | --- |
| MD5 | `400c5085a87b2d8509a77952cfb14aec` |
| SHA-1 | `8dff1444373a782fc4d55ca4fc2067af0d6d4537` |
| SHA-256 | `f8245ad773bcfda35b0420649f84675b4891b6a1e60cdb658445a188046e93e6` |

- **Shannon Entropy**: 7.8278
- **Detected Magic Bytes**: PNG Image (png)
- **EOF Trailer Check**: Trailer found (Offset: 3580)

## 📊 Metadata Analysis
No EXIF metadata fields extracted.

## 🔤 Strings Analysis
- ASCII strings found: 61
- Unicode strings found: 0

## 🧬 LSB Analysis
| Channel | One's Ratio | Run Ratio | Entropy | Verdict |
| --- | --- | --- | --- | --- |
| R | 0.9642 | 0.0711 | 0.4651 | likely_stego |
| G | 0.9642 | 0.0711 | 0.4651 | likely_stego |
| B | 0.9642 | 0.0711 | 0.4651 | likely_stego |

## 📈 Statistical Analysis
### Chi-Square Stego Test
| Channel | Chi-Stat | P-Value | Verdict |
| --- | --- | --- | --- |
| R | 89674.6849 | 0.0 | clean |
| G | 89674.6849 | 0.0 | clean |
| B | 89619.324 | 0.0 | clean |

### RS-Analysis Test
| Channel | R+ / S+ | R- / S- | Est. Payload | Verdict |
| --- | --- | --- | --- | --- |
| R | 22477 / 23 | 22419 / 80 | 0.13% | clean |
| G | 22477 / 23 | 22419 / 80 | 0.13% | clean |
| B | 22477 / 23 | 22419 / 80 | 0.13% | clean |

## 📦 Embedded Files & Carver
No embedded file signatures detected.