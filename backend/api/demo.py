"""[B03] Built-In Demo Presets Router (Zone A I2C, Zone B PinMap, Zone C CAN, Zone D MOSFET).

- ID: B03 | Job: Serve deterministic offline-ready demo presets via GET /api/demo/presets
- Depends on: fastapi
- Test: pytest tests/test_api.py -v
"""

from __future__ import annotations

from typing import Any
from fastapi import APIRouter

router = APIRouter(prefix="/api/demo", tags=["demo"])

DEMO_PRESETS: tuple[dict[str, Any], ...] = (
    {
        "id": "zone_a_i2c_dual_fault",
        "label": "Zone A · I2C 慢上升沿 + 地址錯 (0x77 vs 0x76)",
        "domain": "i2c",
        "priority": "P0",
        "symptom": "ESP32 編譯燒錄正常，但串口持續顯示 BME280 not detected，感測器無回應。",
        "code_filename": "src/main.cpp",
        "code_content": (
            "#include <Arduino.h>\n"
            "#include <Wire.h>\n"
            "#define I2C_SDA_PIN 21\n"
            "#define I2C_SCL_PIN 22\n"
            "#define I2C_CLOCK_HZ 100000\n"
            "#define BME280_ADDR 0x77\n"
            "void setup() {\n"
            "  Wire.begin(I2C_SDA_PIN, I2C_SCL_PIN);\n"
            "  Wire.setClock(I2C_CLOCK_HZ);\n"
            "  Wire.beginTransmission(BME280_ADDR);\n"
            "}\n"
        ),
        "netlist_json": {
            "board": "CircuitSleuth Fault Board v1.0",
            "zone": "Zone A - I2C",
            "vcc_v": 3.3,
            "components": [
                {"ref": "U1", "part": "ESP32-WROOM-32", "type": "mcu"},
                {"ref": "U2", "part": "BME280", "type": "sensor", "default_i2c_addr": "0x76", "sdo_pin": "GND"},
                {"ref": "R_PU_SDA", "part": "47k", "type": "resistor", "populated": True, "note": "Fault jumper SDA"},
                {"ref": "R_PU_SCL", "part": "47k", "type": "resistor", "populated": True, "note": "Fault jumper SCL"},
                {"ref": "C_BUS", "part": "470pF", "type": "capacitor", "populated": True},
            ],
            "nets": {
                "SDA": ["U1.GPIO21", "U2.SDA", "R_PU_SDA.2", "C_BUS.1", "TP1"],
                "SCL": ["U1.GPIO22", "U2.SCL", "R_PU_SCL.2", "TP2"],
                "3V3": ["U1.3V3", "U2.VDD", "R_PU_SDA.1", "R_PU_SCL.1"],
                "GND": ["U1.GND", "U2.GND", "U2.SDO", "C_BUS.2", "TP_GND_A"],
            },
        },
    },
    {
        "id": "zone_b_pinmap_gpio34",
        "label": "Zone B · ESP32 GPIO34 Input-Only 輸出錯配",
        "domain": "generic",
        "priority": "P1",
        "symptom": "編譯燒錄完全正常，但 LED 負載永遠不亮，量測 TP3 沒任何電平變化。",
        "code_filename": "src/led_test.cpp",
        "code_content": (
            "#include <Arduino.h>\n"
            "#define LED_OUT_PIN 34\n"
            "void setup() {\n"
            "  pinMode(LED_OUT_PIN, OUTPUT);\n"
            "  digitalWrite(LED_OUT_PIN, HIGH);\n"
            "}\n"
        ),
        "netlist_json": {
            "board": "CircuitSleuth Fault Board v1.0",
            "zone": "Zone B - PinMap",
            "vcc_v": 3.3,
            "components": [
                {"ref": "U1", "part": "ESP32-WROOM-32", "type": "mcu"},
                {"ref": "LED1", "part": "Red LED", "type": "led"},
            ],
            "nets": {"PIN_SIG": ["U1.GPIO34", "LED1.A", "TP3"]},
        },
    },
    {
        "id": "zone_c_can_missing_term",
        "label": "Zone C · CAN Bus 缺 120Ω 終端電阻",
        "domain": "can",
        "priority": "P2",
        "symptom": "500 kbps CAN Bus 出現大量 CRC Error 與 Bus-Off。",
        "code_filename": "src/can_node.cpp",
        "code_content": (
            '#include "driver/twai.h"\n'
            "twai_timing_config_t t_config = TWAI_TIMING_CONFIG_500KBITS();\n"
            "twai_general_config_t g_config = TWAI_GENERAL_CONFIG_DEFAULT(5, 4, TWAI_MODE_NORMAL);\n"
        ),
        "netlist_json": {
            "board": "CircuitSleuth Fault Board v1.0",
            "zone": "Zone C - CAN",
            "vcc_v": 3.3,
            "components": [
                {"ref": "U3", "part": "SN65HVD230", "type": "transceiver"},
                {"ref": "R_TERM", "part": "120", "type": "resistor", "populated": False, "note": "CAN term jumper removed"},
            ],
            "nets": {"CANH": ["U3.CANH", "R_TERM.1", "TP4"], "CANL": ["U3.CANL", "R_TERM.2", "TP5"]},
        },
    },
    {
        "id": "zone_d_mosfet_irf540n",
        "label": "Zone D · 3.3V 直驅 IRF540N 半導通發熱",
        "domain": "mosfet",
        "priority": "P2",
        "symptom": "ESP32 GPIO25 輸出 3.3V 驅動 IRF540N，負載偏暗且 MOSFET 燙手。",
        "code_filename": "src/load_ctrl.cpp",
        "code_content": (
            "#include <Arduino.h>\n"
            "#define MOS_CTRL_PIN 25\n"
            "// Driving IRF540N directly from 3.3V GPIO\n"
            "void setup() { pinMode(MOS_CTRL_PIN, OUTPUT); digitalWrite(MOS_CTRL_PIN, HIGH); }\n"
        ),
        "netlist_json": {
            "board": "CircuitSleuth Fault Board v1.0",
            "zone": "Zone D - MOSFET",
            "vcc_v": 3.3,
            "components": [
                {"ref": "U1", "part": "ESP32-WROOM-32", "type": "mcu"},
                {"ref": "Q1", "part": "IRF540N", "type": "mosfet"},
            ],
            "nets": {"MOS_G": ["U1.GPIO25", "Q1.G", "TP6"]},
        },
    },
)


@router.get("/presets")
def list_demo_presets() -> dict[str, Any]:
    """Return offline-ready presets for Zone A (I2C), Zone B (PinMap), Zone C (CAN), and Zone D (MOSFET)."""
    return {"presets": list(DEMO_PRESETS)}
