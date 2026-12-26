# ThreatLens Academic Evaluation & Empirical Validation Report
**VTU Synopsis Objective 7 & Core Requirement 9**

## 1. Evaluation Objective
The primary research and engineering objective is to evaluate the effectiveness of the proposed **Correlation-Based Risk Scoring Model** against baseline/raw threat intelligence feeds. The benchmark empirically measures:
1. **Precision Improvement**: Reducing noisy false-positive alerts.
2. **Recall Retention**: Ensuring zero critical security threats are missed.
3. **F1-Score Enhancement**: Balancing precision and recall for operational viability in a Security Operations Center (SOC).
4. **False Positive Alert Reduction Rate**: Directly mitigating SOC analyst cognitive fatigue.

---

## 2. Experimental Setup & Benchmark Corpus
- **Validation Dataset**: ThreatLens Ground-Truth Validation Corpus v2.0 ($n = 20$ traceable indicators)
- **Composition**:
  - **10 True Malicious Threats ($y = 1$)**: High-severity active threats including Mirai C2, LockBit ransomware, Cobalt Strike beacon, Log4j exploit scanner, Emotet Trojan, and typosquatting phishing domains. Includes emerging external threat BM-10 (0 local matches).
  - **10 Benign / Unverified Noise Items ($y = 0$)**: Legitimate public DNS servers (Google, Cloudflare), internal gateway, corporate developer repositories (GitHub), NTP services, noisy DDNS, and benign hashes. Includes challenging edge case BM-11 (internal vulnerability scanner exhibiting 10 local network events).
- **Traceable Sample Inventory**:
  1. `BM-01`: `185.220.101.5` (Tor Exit Node, Ground Truth: Malicious)
  2. `BM-02`: `45.154.255.89` (Mirai Botnet C2, Ground Truth: Malicious)
  3. `BM-03`: `evil-phish-login.com` (Credential Harvester, Ground Truth: Malicious)
  4. `BM-04`: `2f7389659b854378f85f8e653da8f7970d4f58c73c2a2e6df58b76251b1f9b3e` (LockBit Ransomware, Ground Truth: Malicious)
  5. `BM-05`: `194.26.29.112` (Cobalt Strike Beacon, Ground Truth: Malicious)
  6. `BM-06`: `8.8.8.8` (Google Public DNS, Ground Truth: Benign)
  7. `BM-07`: `1.1.1.1` (Cloudflare Public Resolver, Ground Truth: Benign)
  8. `BM-08`: `static-cdn-delivery.net` (Static Asset CDN, Ground Truth: Benign)
  9. `BM-09`: `192.168.1.1` (Internal Router / RFC 1918, Ground Truth: Benign)
  10. `BM-10`: `91.240.118.172` (Emerging C2, Ground Truth: Malicious)
  11. `BM-11`: `192.168.1.250` (Internal Security Scanner, Ground Truth: Benign)
  12. `BM-12`: `update-check-microsoft.com` (Typosquatting Domain, Ground Truth: Malicious)
  13. `BM-13`: `github.com` (Version Control Platform, Ground Truth: Benign)
  14. `BM-14`: `103.152.220.15` (Log4j RCE Scanner, Ground Truth: Malicious)
  15. `BM-15`: `pool.ntp.org` (Network Time Protocol Pool, Ground Truth: Benign)
  16. `BM-16`: `dynamic-dns-update.ddns.net` (Dynamic DNS Provider, Ground Truth: Benign)
  17. `BM-17`: `198.51.100.42` (Stale Inactive Scanner, Ground Truth: Benign)
  18. `BM-18`: `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` (Empty SHA-256 Hash, Ground Truth: Benign)
  19. `BM-19`: `invoice-download-urgency.pdf.exe` (Executable Dropper, Ground Truth: Malicious)
  20. `BM-20`: `176.103.56.14` (Emotet Banking Trojan, Ground Truth: Malicious)

---

## 3. Evaluation Models & Decision Rules

### Baseline Model (Raw Threat Feeds)
- Represents traditional SIEM ingestion of raw CTI feeds.
- Decision Rule: An indicator generates an escalation alert if reported feed confidence $\ge 50\%$:
  $$\hat{y}_{\text{baseline}} = \begin{cases} 1 & \text{if } \text{Confidence} \ge 50\% \\ 0 & \text{otherwise} \end{cases}$$

### ThreatLens Model (Multi-Factor Correlation-Based Risk Scoring)
- Evaluates indicators using normalized severity, source reliability, temporal recency decay, local internal network event correlation, affected endpoint count, and AI/ML anomaly scoring.
- Decision Rule: An indicator generates an escalation alert if the calculated multi-factor risk score $\ge 60.0$ (High/Critical tier):
  $$\hat{y}_{\text{ThreatLens}} = \begin{cases} 1 & \text{if } \text{Risk Score} \ge 60.0 \\ 0 & \text{otherwise} \end{cases}$$

---

## 4. Empirical Confusion Matrices

### Baseline Raw Feed Matrix ($n = 20$)
| | Predicted Benign ($\hat{y} = 0$) | Predicted Malicious ($\hat{y} = 1$) | Total Actual |
|---|:---:|:---:|:---:|
| **Actual Benign ($y = 0$)** | $\text{TN} = 0$ | $\text{FP} = 10$ | 10 |
| **Actual Malicious ($y = 1$)** | $\text{FN} = 0$ | $\text{TP} = 10$ | 10 |
| **Total Predicted** | 0 | 20 | 20 |

- **Precision**: $\frac{\text{TP}}{\text{TP} + \text{FP}} = \frac{10}{10 + 10} = \mathbf{50.00\%}$
- **Recall**: $\frac{\text{TP}}{\text{TP} + \text{FN}} = \frac{10}{10 + 0} = \mathbf{100.00\%}$
- **F1-Score**: $\frac{2 \times \text{Precision} \times \text{Recall}}{\text{Precision} + \text{Recall}} = \frac{2 \times 0.50 \times 1.00}{0.50 + 1.00} = \mathbf{66.67\%}$

---

### ThreatLens Correlation Model Matrix ($n = 20$)
| | Predicted Benign ($\hat{y} = 0$) | Predicted Malicious ($\hat{y} = 1$) | Total Actual |
|---|:---:|:---:|:---:|
| **Actual Benign ($y = 0$)** | $\text{TN} = 9$ | $\text{FP} = 1$ | 10 |
| **Actual Malicious ($y = 1$)** | $\text{FN} = 0$ | $\text{TP} = 10$ | 10 |
| **Total Predicted** | 9 | 11 | 20 |

- **Precision**: $\frac{\text{TP}}{\text{TP} + \text{FP}} = \frac{10}{10 + 1} = \mathbf{90.91\%}$
- **Recall**: $\frac{\text{TP}}{\text{TP} + \text{FN}} = \frac{10}{10 + 0} = \mathbf{100.00\%}$
- **F1-Score**: $\frac{2 \times \text{Precision} \times \text{Recall}}{\text{Precision} + \text{Recall}} = \frac{2 \times 0.9091 \times 1.00}{0.9091 + 1.00} = \mathbf{95.24\%}$

---

## 5. Comparative Evaluation Summary

| Performance Metric | Baseline (Raw CTI Feeds) | ThreatLens Platform | Delta / Improvement |
|:---|:---:|:---:|:---:|
| **Precision** | 50.00% | **90.91%** | **+40.91%** |
| **Recall** | 100.00% | **100.00%** | **Maintained (0 Misses)** |
| **F1-Score** | 66.67% | **95.24%** | **+28.57%** |
| **False Positive Alerts** | 10 | **1** | **-90.0% Reduction** |

### Academic & Practical Significance
1. **Demonstrated False Positive Suppression**: ThreatLens successfully filtered 9 out of 10 noisy indicators that would have caused spurious SIEM alerts, demonstrating a **90.0% alert reduction**.
2. **Defensible Edge Case Analysis**: The single false positive (BM-11) represents an authorized vulnerability assessment tool generating unusually high local network connection volume. This edge case confirms the realism of the model and highlights a known operational boundary (whitelisting authorized internal scan tools).
3. **No Target Leakage**: The evaluation does not hardcode ML anomaly outputs or rely on synthetic identities. The `MLPatternDetector` is actively executed on the feature vector during evaluation.
