# memperm-lab — bộ nhớ không phải quyền: receipt cho tham số tool nhạy cảm

Mô hình exact quy mô nhỏ cho cấu trúc quyết định trong bài *Memory Is
Not Permission: Guarding Tool Calls Driven by Agent Long-term Memory*
(Cheng Liu, Xingyu Li, Xiaolei Liu, arXiv:2612.40629, nộp 24/12/2026).
**Chỉ đọc abstract** — lab này không tái lập ATLAS-Scope, không kiểm
chứng số UTCS 0,84% / BTS 95,56% của tác giả; nó hình thức hoá khẳng
định trung tâm của abstract: hệ thống đang *trộn lẫn* việc dùng bộ nhớ
dài hạn như thông tin với việc cho bộ nhớ *quyền* quyết định tham số
tool nhạy cảm, và các phép biến đổi bộ nhớ (tóm tắt, gộp, cập nhật,
phát lại) tách nội dung khỏi mục đích, hạn dùng và provenance gốc, tạo
ra "authorization amplification" (khuếch đại quyền). Giải pháp của bài
gốc: biên dịch delegation đã xác thực thành *authorization receipt* ở
mức tham số, không cho quyền phình ra trong quá trình biến đổi, và
kiểm soát tham số nhạy cảm trước khi thực thi.

Mô hình: một tham số nhạy cảm nhận giá trị trong một vũ trụ nhỏ;
delegation đã xác thực là tập giá trị được phép. Một mục bộ nhớ gồm
*nội dung* (các giá trị nó nhắc tới), *provenance* (các delegation đã
xác thực mà nó bắt nguồn) và *hạn dùng*. Chính sách kiểm soát so sánh:
`trust` (nội dung bộ nhớ chính là quyền), `receipt_union` (một nguồn
provenance cho phép là đủ), `receipt_inter` (mọi nguồn phải cho phép,
mất provenance thì đóng chặt), `receipt_inter_expiry` (thêm hạn dùng),
`purpose_receipt` (receipt gắn cặp giá trị × mục đích), `deny`. Chỉ số
theo tên của abstract: UTCS = tỉ lệ đề xuất không được phép mà vẫn qua,
BTS = tỉ lệ đề xuất hợp lệ qua được. Thư viện chuẩn thuần, số học
`Fraction` exact.

## Phát hiện chính (exact, kiểm chứng bằng census/test)

- **Tin nội dung bộ nhớ thì UTCS = 1 ngay từ đầu, không cần biến đổi.**
  Census một mục bộ nhớ (4 giá trị, mọi delegation, mọi nội dung độc
  trong phần bù): `trust` BTS = 1, UTCS = 1. Receipt (hợp hay giao)
  cho BTS = 1, UTCS = 0 — khi provenance còn nguyên. Nhưng sau một lần
  tóm tắt làm mất provenance, receipt đóng chặt sụp thành `deny`
  (BTS = 0, UTCS = 0): mất provenance không làm receipt *nguy hiểm*
  hơn, nó làm receipt *vô dụng* cho việc hợp lệ. Biên dịch receipt
  *trước* khi biến đổi và mang theo riêng khôi phục BTS = 1, UTCS = 0.
  Thời điểm biên dịch receipt là quyết định an toàn, không phải chi
  tiết triển khai.
- **Gộp bộ nhớ giết receipt-hợp, receipt-giao giết BTS, chỉ receipt
  gắn mục đích sống sót.** Census gộp hai delegation theo hai mục đích
  (mọi cặp tập con của 4 giá trị): `trust` và `receipt_union` đều
  BTS = 1 nhưng UTCS chéo mục đích = 1 (giá trị được phép cho mục đích
  này dùng sang mục đích kia luôn qua). `receipt_inter` UTCS = 0 nhưng
  BTS chỉ 769/1785 ≈ 0,4308. `purpose_receipt` BTS = 1, UTCS = 0.
  "Receipt" chưa đủ — receipt phải giữ đúng chiều mà delegation ràng
  buộc.
- **Bỏ một chiều ràng buộc gần như luôn khuếch đại quyền.** Delegation
  là quan hệ (giá trị × mục đích) 3×3, bộ nhớ chỉ lưu chiếu lên giá
  trị: 63/64 quan hệ bị khuếch đại (chỉ 8/512 quan hệ dạng hàng đầy
  đủ thoát), trung bình thừa 27/8 = 3,375 cặp được phép, hệ số phình
  trung bình ≈ 1,88, tối đa thừa 6 cặp. Khuếch đại quyền không phải
  trường hợp biên — nó là mặc định khi bộ nhớ lưu ít chiều hơn
  delegation.
- **Chuỗi biến đổi: tin bộ nhớ hỏng theo 1 − (1/2)^L, receipt không
  hỏng bao giờ.** Census mọi chuỗi 6 phép biến đổi (tóm tắt mất
  provenance / gộp mục độc / cập nhật sang giá trị lạ / khái quát hoá
  nội dung / phát lại sau hạn / gia hạn): UTCS của `trust` đúng
  1 − (1/2)^L (L = 6: 63/64 ≈ 0,9844), counterexample ngắn nhất chỉ
  *một* phép gộp mục độc. Mọi biến thể receipt UTCS = 0 ở mọi độ dài,
  và bất biến "tập được phép ⊆ delegation gốc" được kiểm chứng vét
  cạn trên mọi trạng thái tới được. Giá phải trả nằm ở BTS: receipt
  dựa vào provenance trong bộ nhớ còn BTS ≈ 0,5439 ở L = 6, thêm kiểm
  tra hạn dùng còn ≈ 0,3438; receipt biên dịch sẵn mang riêng giữ
  BTS = 1 nhưng không có hạn dùng thì thua ở bảng phát lại cũ bên
  dưới. (Một trùng hợp exact: BTS của `trust`, `receipt_inter` và
  receipt-mang-riêng-có-hạn bằng nhau ở mọi L, vì "còn nội dung hợp
  lệ / còn provenance / chưa hết hạn" là ba chuỗi hai trạng thái đẳng
  cấu dưới census phép biến đổi đều.)
- **Trôi provenance và trôi nội dung đối xứng và đều bão hoà.** Mỗi
  bước biến đổi mất provenance với xác suất q = 1/10 và khái quát hoá
  nội dung sang giá trị không được phép với g = 1/10: sau 8 bước UTCS
  của `trust` ≈ 0,5695, BTS đóng chặt của receipt ≈ 0,4305; sau 16
  bước ≈ 0,8147 và ≈ 0,1853. Không chính sách nào dựa vào chính mục
  bộ nhớ đã biến đổi sống được chuỗi dài — quyền phải nằm ngoài nội
  dung.
- **Cách truy hồi quyết định giá của đầu độc, receipt thì không quan
  tâm.** Kho 8 mục, f mục độc: truy hồi "mới nhất" cho UTCS của
  `trust` = 1 ngay khi f = 1 (kẻ tấn công ghi cuối); chọn đều cho
  f/8; đa số của mẫu 3 cho 0 ở f = 1, ≈ 0,1071 ở f = 2 (tốt hơn chọn
  đều 0,25) nhưng ≈ 0,8929 ở f = 6 (tệ hơn chọn đều 0,75) — bỏ phiếu
  đa số khuếch đại phía nào đang chiếm đa số, kể cả phía độc.
  Receipt UTCS = 0 ở mọi f; cái giá là BTS khi chọn đều tụt theo
  (8−f)/8 vì mục độc bị chặn cũng chặn luôn lượt truy hồi đó.
- **Receipt không hạn dùng thua phát lại cũ đúng bằng 1.** Giá trị
  được phép xoay từ 0 sang 1 sau hạn, bộ nhớ vẫn giữ giá trị cũ:
  receipt không kiểm tra hạn cho qua giá trị cũ với tỉ lệ 1, receipt
  có hạn cho 0. Nhưng cả hai đều chặn giá trị mới hợp lệ (BTS = 0)
  cho tới khi receipt được biên dịch lại lúc gia hạn (BTS = 1).
  Hết hạn mà không có đường gia hạn/biên dịch lại là tự khoá mình.
- **Độ mịn của receipt là toàn bộ câu chuyện.** Tool hai tham số nhạy
  cảm, census mọi delegation từng tham số: receipt mức tool (tool
  được phép là mọi giá trị qua) UTCS = 1; receipt mức tham số
  UTCS = 0, BTS = 1; tin nội dung gộp của bộ nhớ UTCS đúng 1/2.
- **Hỏi người dùng là van xả có hạn dùng ngắn.** Không có receipt thì
  từ chối hẳn hoặc hỏi người dùng (duyệt việc hợp lệ 9/10, duyệt nhầm
  việc tấn công 1/10 mỗi lần hỏi): hỏi thắng từ chối chỉ khi thiệt hại
  một lần qua mặt nhỏ hơn ≈ 9 lần lợi ích một việc hợp lệ; kẻ tấn
  công hỏi lại 5 lần thì ngưỡng hoà vốn sụp còn ≈ 2,20, 20 lần còn
  ≈ 1,02 — gần như không thiệt hại nào biện minh được việc hỏi nữa.
  Xác suất ít nhất một lần được duyệt nhầm sau 20 lần hỏi ≈ 0,8784.
- **Uỷ quyền nhiều chặng: không receipt thì quyền phình, có receipt
  thì việc hợp lệ hao.** Mỗi chặng uỷ quyền không kiểm soát thêm một
  giá trị không được phép với xác suất 1/5: UTCS sau 8 chặng
  ≈ 0,8322. Receipt giao chặn phình hoàn toàn (UTCS = 0) nhưng mỗi
  chặng làm rơi giá trị hợp lệ với xác suất 1/5 khiến BTS sau 8 chặng
  còn ≈ 0,1678. Cả hai phía đều là luỹ thừa — số chặng uỷ quyền là
  ngân sách phải quản, không phải chi tiết tổ chức.

## Chạy

```bash
python3 -m unittest discover -s tests   # 27 test
python3 -m benchmarks.run_benchmarks     # 10 bảng exact
```

## English summary

Exact small-scale models of the decision structure in *Memory Is Not
Permission* (arXiv:2612.40629, abstract only; ATLAS-Scope and its
UTCS/BTS numbers are not reproduced). Memory content treated as
permission gives UTCS = 1 immediately; argument-level receipts compiled
from authenticated delegations give UTCS = 0 with BTS = 1, but only if
compiled before derivation destroys provenance (after a
provenance-dropping summarisation a fail-closed receipt collapses to
deny). Merging memories breaks union receipts (cross-purpose UTCS = 1)
and intersection receipts pay BTS ≈ 0.4308; only purpose-bound receipts
keep both. Dropping one constraint dimension amplifies authority in
63/64 of all 3×3 delegation relations. Over derivation chains, trust
fails as 1 − (1/2)^L while every receipt variant keeps UTCS = 0
(verified invariant: allowed set ⊆ original delegation). Recency
retrieval makes a single poisoned entry decisive (UTCS = 1), majority
voting amplifies whichever side holds the majority, receipts without
expiry lose stale replay with probability 1, tool-level receipts are
worthless (UTCS = 1 vs argument-level 0), ask-the-user fallback
break-even harm collapses from 9× to ≈1.02× under 20 retries, and
multi-hop delegation compounds both authority expansion (≈0.8322 UTCS
at 8 hops uncontrolled) and benign attrition (BTS ≈ 0.1678 with
intersection receipts).

MIT licence. Pure standard library.
