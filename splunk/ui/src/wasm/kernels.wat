;; webprint scoring kernels (DESIGN.md 10.5). Pointers are byte offsets into the exported
;; memory, which the JS loader (wasm/loader.js) manages. Arithmetic is exactly the Python
;; order: products f64(q) * f64(v), summed per unique from +0.0 in the query's column order,
;; rounded to f32 once (f32.demote_f64 rounds to nearest even, as numpy's cast).
(module
  (memory (export "memory") 1)

  ;; Inverted-index scoring of query entries [qlo, qhi) against U uniques.
  ;; colPtr: i32[dim+1], colRows: i32[nnz], colData: f32[nnz], qCols: i32[], qVals: f32[],
  ;; acc: f64[U] scratch (zeroed here), out: f32[U].
  (func (export "score_inverted")
    (param $colPtr i32) (param $colRows i32) (param $colData i32)
    (param $qCols i32) (param $qVals i32) (param $qlo i32) (param $qhi i32)
    (param $acc i32) (param $out i32) (param $U i32)
    (local $t i32) (local $c i32) (local $p i32) (local $e i32) (local $qv f64)
    (local $a i32) (local $u i32)
    (memory.fill (local.get $acc) (i32.const 0) (i32.shl (local.get $U) (i32.const 3)))
    (local.set $t (local.get $qlo))
    (block $done
      (loop $q
        (br_if $done (i32.ge_s (local.get $t) (local.get $qhi)))
        (local.set $c (i32.load (i32.add (local.get $qCols) (i32.shl (local.get $t) (i32.const 2)))))
        (local.set $qv (f64.promote_f32 (f32.load (i32.add (local.get $qVals) (i32.shl (local.get $t) (i32.const 2))))))
        (local.set $p (i32.load (i32.add (local.get $colPtr) (i32.shl (local.get $c) (i32.const 2)))))
        (local.set $e (i32.load (i32.add (local.get $colPtr) (i32.shl (i32.add (local.get $c) (i32.const 1)) (i32.const 2)))))
        (block $pd
          (loop $post
            (br_if $pd (i32.ge_s (local.get $p) (local.get $e)))
            (local.set $a (i32.add (local.get $acc)
              (i32.shl (i32.load (i32.add (local.get $colRows) (i32.shl (local.get $p) (i32.const 2)))) (i32.const 3))))
            (f64.store (local.get $a)
              (f64.add (f64.load (local.get $a))
                (f64.mul (local.get $qv)
                  (f64.promote_f32 (f32.load (i32.add (local.get $colData) (i32.shl (local.get $p) (i32.const 2))))))))
            (local.set $p (i32.add (local.get $p) (i32.const 1)))
            (br $post)))
        (local.set $t (i32.add (local.get $t) (i32.const 1)))
        (br $q)))
    ;; out[u] = f32(acc[u]), two at a time
    (local.set $u (i32.const 0))
    (block $cd
      (loop $cv
        (br_if $cd (i32.ge_s (i32.add (local.get $u) (i32.const 1)) (local.get $U)))
        (v128.store64_lane 0
          (i32.add (local.get $out) (i32.shl (local.get $u) (i32.const 2)))
          (f32x4.demote_f64x2_zero (v128.load (i32.add (local.get $acc) (i32.shl (local.get $u) (i32.const 3))))))
        (local.set $u (i32.add (local.get $u) (i32.const 2)))
        (br $cv)))
    (if (i32.lt_s (local.get $u) (local.get $U))
      (then
        (f32.store (i32.add (local.get $out) (i32.shl (local.get $u) (i32.const 2)))
          (f32.demote_f64 (f64.load (i32.add (local.get $acc) (i32.shl (local.get $u) (i32.const 3)))))))))

  ;; Row-wise scoring of two dense queries at once against uniques [ulo, uhi).
  ;; indptr: i32[U+1], indices: i32[nnz], data: f32[nnz], Qd2: f64 pairs [dim][2] (query a in
  ;; lane 0, b in lane 1; zero off the query's columns), out2: f32 pairs [U][2].
  ;; Each lane sums its query's products in ascending column order: bit-identical to
  ;; score_inverted (adding the ±0 products of absent columns never changes the sum).
  (func (export "score_rows_f64x2")
    (param $indptr i32) (param $indices i32) (param $data i32) (param $Qd2 i32)
    (param $ulo i32) (param $uhi i32) (param $out2 i32)
    (local $u i32) (local $p i32) (local $e i32) (local $s v128)
    (local.set $u (local.get $ulo))
    (block $done
      (loop $row
        (br_if $done (i32.ge_s (local.get $u) (local.get $uhi)))
        (local.set $p (i32.load (i32.add (local.get $indptr) (i32.shl (local.get $u) (i32.const 2)))))
        (local.set $e (i32.load (i32.add (local.get $indptr) (i32.shl (i32.add (local.get $u) (i32.const 1)) (i32.const 2)))))
        (local.set $s (v128.const f64x2 0 0))
        (block $nd
          (loop $nz
            (br_if $nd (i32.ge_s (local.get $p) (local.get $e)))
            (local.set $s (f64x2.add (local.get $s)
              (f64x2.mul
                (v128.load (i32.add (local.get $Qd2)
                  (i32.shl (i32.load (i32.add (local.get $indices) (i32.shl (local.get $p) (i32.const 2)))) (i32.const 4))))
                (f64x2.splat (f64.promote_f32 (f32.load (i32.add (local.get $data) (i32.shl (local.get $p) (i32.const 2)))))))))
            (local.set $p (i32.add (local.get $p) (i32.const 1)))
            (br $nz)))
        (v128.store64_lane 0 (i32.add (local.get $out2) (i32.shl (local.get $u) (i32.const 3)))
          (f32x4.demote_f64x2_zero (local.get $s)))
        (local.set $u (i32.add (local.get $u) (i32.const 1)))
        (br $row))))

  ;; Probe for the capability check: f64x2 lanes add.
  (func (export "probe") (result f64)
    (f64x2.extract_lane 1 (f64x2.add (v128.const f64x2 1 2) (v128.const f64x2 3 4))))
)
