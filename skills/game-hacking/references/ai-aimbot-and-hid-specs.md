# AI Visual Aimbot (YOLO/TensorRT) & HID Bridge Specifications

Companion reference for [game-hacking](../SKILL.md). Load when modeling authorized lab CV benchmarks or decoding hardware HID bridge traffic.

## YOLO -> ONNX -> TensorRT Benchmark Workflow (Authorized Lab)
1. **Dataset collection:** capture diverse gameplay frames across maps, lighting, skins, distances, poses, occlusion/smoke, plus negative frames (empty scenes, friendlies). Determine dataset size from learning curves rather than fixed counts.
2. **Annotation:** normalized YOLO labels `<class_id> <cx> <cy> <w> <h>` (e.g., `0: enemy_body`, `1: enemy_head`, `2: friendly`) via LabelImg, CVAT, Roboflow, or Label Studio.
3. **Augmentation:** mosaic, mixup, copy-paste, brightness/contrast, ROI crop, motion blur, and compression noise — avoid aspect-ratio distortion.
4. **Training & held-out eval:** `yolo detect train data=game_dataset.yaml model=yolov8n.pt epochs=100 imgsz=640 batch=16 device=0`; evaluate `mAP@0.5` and `mAP@0.5:0.95` on **held-out** maps/skins/patches/capture paths, choosing confidence/IoU thresholds from downstream error cost.
5. **Export:** `yolo export model=best.pt format=onnx simplify=True opset=17` -> `yolo export model=best.pt format=engine half=True device=0` (or `trtexec --onnx=best.onnx --saveEngine=best.engine --fp16 --workspace=4096`). Benchmark FP16 vs FP32 on target hardware (INT8 needs calibration + accuracy checks) and match exporter output tensor shape/NMS layout (`resize -> normalize -> HWC->CHW`).

## External HID Bridge Wire Specs (Verify Against Target Firmware)
- **KMBox Net (UDP):** 16-byte little-endian header: `0x00 MAC` (4 B device UUID/auth), `0x04 RAND` (4 B), `0x08 INDEXPTS` (4 B seq/replay counter), `0x0C CMD` (4 B). Example firmware/API command codes: `0xAF3C2828` `connect`, `0xAEDE7345` `mouse_move`, `0xAEDE7346` `mouse_automove`, `0xA238455A` `mouse_beizer`, `0x9823AE8D` `mouse_left`, `0x238D8212` `mouse_right`, `0x97A3AE8D` `mouse_middle`, `0xFFEEAD38` `mouse_wheel`, `0x123C2C2F` `keyboard_all`; supports `enc_*` encrypted frames and `monitor()` pass-through + inject.
- **KMBox B / B Pro:** USB CDC serial (COM port, firmware-configured baud, commonly `115200`), ASCII or binary frames.
- **Arduino Leonardo (ATmega32U4) / Teensy HID:** generic mouse HID descriptor (buttons 3 b + X/Y delta 8–16 b) driven by custom serial lines (typically `M,dx,dy\n`, `C,btn\n`, `K,key\n`).
