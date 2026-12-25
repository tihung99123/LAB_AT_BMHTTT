# Project 2 — `ctgov`: đo năng lực dự phòng của hạ tầng CT log

Đây là **project thứ hai**, tách riêng khỏi `project-demo/` (verifier). Mục đích: đo
một thứ mà paper tyaf018 **không** đo — *hạ tầng CT log có bao nhiêu operator độc lập
cùng phục vụ trong từng cửa sổ thời gian, và có tháng nào thiếu dự phòng hay không*.

Paper đo **thể chế**: ballot, CA/browser share, HTTPS adoption, mis-issuance.
Project này đo **vận hành**: redundancy của CT log theo thời gian.

> ⚠️ Đơn vị đo là **log entry / operator**, không phải certificate share.
> Không dùng dữ liệu này để thực thi CT enforcement ngoài Chrome (Chrome CT AUP).

---

## 1. Vì sao đây là "tối ưu hơn paper"

| | Paper tyaf018 | `ctgov` |
|---|---|---|
| Câu hỏi | WebPKI phân bổ quyền lực thế nào | Hạ tầng CT có đủ operator dự phòng không |
| Đơn vị | CA/browser share, ballot | Log entry, operator, tháng |
| Dữ liệu | CT list + số liệu lịch sử | Cùng CT list v3, dùng `temporal_interval` |
| Đầu ra | Bảng thống kê thể chế | `coverage_score`, timeline 24 tháng, 4 mã risk |
| Kiểm chứng | Không có artifact tái lập | SHA-256 snapshot + JSON/MD đã lưu |

Điểm mới về phương pháp: **lọc đồng thời `state` và `temporal_interval`** — một entry
`retired` vẫn có `end_exclusive` ở tương lai, nên nếu chỉ lọc theo state sẽ đếm sai.

---

## 2. Chạy

```powershell
cd project-ctgov
python -m ctgov.cli analyze  --start 2026-01 --end 2028-01
python -m ctgov.cli timeline --start 2026-01 --end 2028-01
python -m ctgov.cli risk     --start 2026-01 --end 2028-01
python -m ctgov.gui          # tkinter, 3 tab
python -m pytest -q          # 8 passed
```

Exit code: `0` = không có finding `critical`; `2` = có `critical` (GOV-001);
`1` = lỗi đầu vào (snapshot không đọc được, cửa sổ rỗng).

Sinh lại artifact:

```powershell
python -m ctgov.cli analyze --start 2026-01 --end 2028-01 `
  --json artifacts/coverage-2026-2028.json `
  --markdown artifacts/coverage-2026-2028.md
```

Không có dependency ngoài stdlib. Snapshot mặc định:
`../docs/assets/log_list_v3_snapshot_20261206.json`
(sha256 `d72a7adb…09963`, đã verify bytes + schema + chữ ký bằng
`docs/assets/verify_ct_snapshot.py`).

---

## 3. Kết quả đo được (cửa sổ 2026-01 → 2028-01, 24 tháng)

Nguồn: `artifacts/coverage-2026-2028.json`, sinh lại bằng lệnh ở §2.

### 3.1 Coverage (operator độc lập)

| Chỉ số | Giá trị |
|---|---:|
| Tổng entry trong snapshot | 89 |
| Tổng operator | 11 |
| Operator tối thiểu trong 1 tháng | **2** |
| Operator trung bình / tháng | 8.38 |
| Ngưỡng đặt ra | 3 |
| Số tháng dưới ngưỡng | **6 / 24** |
| Coverage score | **0.75** |
| Tháng chỉ còn 1 operator | 0 |
| Chuỗi tháng liên tiếp tệ nhất | 0 |
| Tháng tệ nhất | 2026-01 (2 operator, 3 entry, HHI 5556) |

### 3.2 MMD (tốc độ công bố của log)

| Chỉ số | Giá trị |
|---|---:|
| Entry active trong cửa sổ | 60 |
| Entry MMD > 3600s | 23 |
| Tỷ lệ MMD chậm | 38.3% |
| Entry MMD = 24h | 26 |

### 3.3 Lifecycle

| Chỉ số | Giá trị |
|---|---:|
| usable | 55 |
| qualified | 25 |
| readonly | 6 |
| retired | 3 |
| Retired nhưng `end_exclusive` ở tương lai | 1 (`letsencrypt_oak2026h2`, end 2027-01-20) |

### 3.4 Timeline 24 tháng (rút gọn)

| Giai đoạn | Entry | Operator | HHI operator | Diễn giải |
|---|---:|---:|---:|---|
| 2026-01 → 2026-06 | 3 | 2 | 5556 | Chỉ Cloudflare + TrustAsia → dưới ngưỡng |
| 2026-07 → 2026-11 | 21 | 10 | 1247 | Đủ dự phòng |
| 2026-12 | 19 | 9 | 1413 | Một entry hết hạn giữa tháng |
| 2027-01 → 2027-05 | 22 | 11 | 1157 | Đủ dự phòng |
| 2027-06 | 20 | 10 | 1300 | — |
| 2027-07 → 2027-11 | 20 | 11 | 1100 | — |
| 2027-12 | 18 | 10 | 1235 | Entry hết hạn dần về cuối cửa sổ |

Bảng đầy đủ 24 dòng: `artifacts/coverage-2026-2028.md` mục “Timeline theo tháng”.

### 3.5 Risk findings (4 mã)

| Code | Severity | Điều kiện | Kết quả trên snapshot này |
|---|---|---|---|
| `GOV-001` | critical | Có tháng ≤ 1 operator | **Không xảy ra** |
| `GOV-002` | high | Có tháng < ngưỡng | **Có** — 6/24 tháng, thấp nhất 2 |
| `GOV-003` | medium | ≥ 50% entry MMD chậm | Không (38.3%) |
| `GOV-004` | low | Entry retired nhưng end ở tương lai | **Có** — 1 entry |

---

## 4. Đọc số liệu cho đúng

- **6 tháng đầu 2026 chỉ có 2 operator** là hệ quả của `temporal_interval` trong
  snapshot, không phải "chỉ có 2 CA trên thế giới". Đây là đo **năng lực log**,
  không đo **thị phần**.
- `coverage_score = 1 - months_below/tháng` — thô, chỉ để so sánh giữa các cửa sổ
  với cùng ngưỡng. Không phải xác suất.
- HHI tính trên **số entry**, không trên số chứng thư đã ghi. Một operator có nhiều
  log nhỏ sẽ làm HHI cao hơn thực tế về lưu lượng.
- Mốc 3600s cho MMD là **lựa chọn vận hành** của đồ án, không phải chuẩn của
  Chrome/CA-B. Có thể đổi bằng `MMD_RISK_THRESHOLD`.

---

## 5. Cấu trúc

```
project-ctgov/
├─ ctgov/
│  ├─ core.py       # load_snapshot, entries, timeline, analyze, risk_findings
│  ├─ cli.py        # analyze | timeline | risk, xuất JSON + Markdown
│  └─ gui.py        # tkinter 3 tab: Coverage, Timeline, Risk
├─ tests/test_ctgov.py   # 8 test, không cần mở cửa sổ
├─ artifacts/
│  ├─ coverage-2026-2028.json
│  ├─ coverage-2026-2028.md
│  └─ timeline-2026-2028.json
└─ pyproject.toml   # script: ctgov, ctgov-gui
```

Chỉ 3 file nguồn. Không có layer/service/repository — mỗi hàm là một phép biến đổi
thuần trên dict, test được headless.

---

## 6. Giới hạn (nói thẳng khi bảo vệ)

1. Snapshot là **một điểm thời gian** (2026-12-05). `temporal_interval` cho biết
   khoảng hiệu lực khai báo, không phải lịch sử thực tế đã quan sát.
2. Ngưỡng 3 operator và 3600s MMD là **do đồ án đặt**; chưa có nguồn chuẩn trích dẫn.
3. Không có ground truth để tính precision/recall cho `GOV-*` — đây là rule-based
   audit, không phải classifier.
4. Không đo lưu lượng thật (SCT count). Muốn có phải crawl log, ngoài phạm vi môn học.
5. Chưa có CI/ablation. `pytest -q` chỉ là smoke test trên đúng snapshot đã commit.

Hướng mở rộng hợp lý: thêm snapshot thứ hai (ví dụ bản v3 kế tiếp) rồi so timeline
để thấy biến động operator — lúc đó `GOV-002` mới có ý nghĩa xu hướng.
