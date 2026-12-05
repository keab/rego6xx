#!/usr/bin/env python3

# More information: http://rago600.sourceforge.net/
#
# Version 1.00 2013-11-13 Magnus Appelquist
#              - Initial release
# Version 2.00 2026-12-05 Andreas Bergvall - Converted to Python 3 and made some additions

import argparse
import datetime
from functools import reduce
import logging
import serial


def main():
    parser = argparse.ArgumentParser(description="Rego6xx reader", prog="rego6xx")

    parser.add_argument(
        "--version",
        action="version",
        version="%(prog)s 2.0 https://github.com/keab/rego6xx",
    )
    parser.add_argument(
        "--port",
        help="Which device serial port can be found on. Default: %(default)s",
        default="/dev/ttyUSB0",
    )
    parser.add_argument("--debug", action="store_true", help="Print debug messages")
    parser.add_argument(
        "--graphite", action="store_true", help="Display in Graphite readable format"
    )
    parser.add_argument(
        "--sensor",
        action="append",
        help='Which sensor to read. Multiple sensor arguments can be added, such as "--sensor GT1 --sensor alarm".',
        required=True,
        choices=Rego.reg.keys(),
    )
    parser.add_argument(
        "--map-name",
        action="append",
        help='Map sensor name on output. Multiple map-name arguments can be added. Example: "--map-name GT2,outdoor --map-name PT1,motor"',
    )
    parser.add_argument(
        "--loops",
        help="",
        type=int,
        default=1,
    )

    args = parser.parse_args()

    if args.debug:
        logging.basicConfig(level=logging.DEBUG)
    console = logging.StreamHandler()
    logging.getLogger("").addHandler(console)

    map_name = {}
    if args.map_name:
        for mapping in args.map_name:
            try:
                sensor, name = mapping.split(",")
            except ValueError:
                logging.warning("Could not parse '%s'", mapping)
                break
            map_name[sensor] = name

    # Calculate longest name so we can print pretty
    name_length = max(
        len(x) for x in (list(Rego.reg.keys()) + list(map_name.values()))
    )

    timestamp = datetime.datetime.now().strftime("%m/%d/%Y, %H:%M:%S")

    s = Rego(port=args.port)
    for i in range(args.loops):
        for sensor in args.sensor:
            value = s.read_sensor(sensor)
            if value is not None:
                output_name = map_name.get(sensor, sensor)
                unit=""
                if "GT" in sensor:
                    printvalue = f"{value * 0.1:.1f}"
                    unit = "C"
                elif sensor=="addheatperc":  
                    printvalue = f"{value * 0.1:.1f}"
                    unit = "%"
                elif sensor == "addheatmax":
                    percentage = min(value * 33.3, 100)
                    printvalue = f"{percentage:.1f}"
                    unit = "%"
                else:
                    printvalue = "ON" if value else "OFF"

                print_line(
                    output_name,
                    printvalue,
                    name_length,
                    args.graphite,
                    timestamp,
                    unit,
                )



def print_line(sensor, value, name_length=10, graphite=False, timestamp=0, unit=""):
    if graphite:
        if value == "ON":
            value = 1
        elif value == "OFF":
            value = 0
        print(f"{sensor} {value} {timestamp}")
    else:
        print(f"{sensor:<{name_length}} = {value} {unit}")


class Rego:
    ser = None

    # Register mapping for Rego600-635:
    reg = {
        "GT1": b"\x02\x09",
        "GT2": b"\x02\x0A",
        "GT3": b"\x02\x0B",
        "GT4": b"\x02\x0C",
        "GT5": b"\x02\x0D",
        "GT6": b"\x02\x0E",
        "GT8": b"\x02\x0F",
        "GT9": b"\x02\x10",
        "GT10": b"\x02\x11",
        "GT11": b"\x02\x12",
        "GT3x": b"\x02\x13",
        "3kW": b"\x01\xff",
        "6kW": b"\x02\x00", #Didn't indicate ON until heatpower was almost 70%
        "P1": b"\x02\x03",
        "P2": b"\x02\x04",
        "VXV": b"\x02\x05",
        "alarm": b"\x02\x06",
        "heatpower": b"\x00\x6c",
        "addheatperc": b"\x00\x6c", #percentage * 10. The same register as provious line
        "addheatmax": b"\x00\x6b",  #The setting in service menu 5.2:how much of the full power shall be used 4=3/3, 2=2/3, 1=1/3
    }

    def __init__(
        self,
        port="/dev/ttyUSB0",
        baudrate=19200,
        parity=serial.PARITY_NONE,
        stopbits=serial.STOPBITS_ONE,
        bytesize=serial.EIGHTBITS,
        timeout=2,
    ):
        self.ser = serial.Serial(
            port=port,
            baudrate=baudrate,
            parity=parity,
            stopbits=stopbits,
            bytesize=bytesize,
            timeout=timeout,
        )
        self.ser.reset_input_buffer()
        self.ser.reset_output_buffer()
        logging.info("Connected to: %s", self.ser.portstr)

    def read_temperature(self, sensor):
        if sensor not in self.reg:
            logging.error("No such sensor")
            return None
        val = self._read_reg(self.reg[sensor])
        if val is None:
            return None
        return float(val) / 10.0

    def read_sensor(self, sensor):
        if sensor not in self.reg:
            logging.error("No such sensor")
            return None
        return self._read_reg(self.reg[sensor])

    def _read_reg(self, reg: bytes):
        # Convert 8-bit bytes to 7-bit shifted bytes:
        n = len(reg)
        shifted = bytes(
            ((b & 0x7F) << (n - 1 - i)) & 0xFF for i, b in enumerate(reg)
        )
        while len(shifted) < 3:
            shifted = b"\x00" + shifted

        frame = b"\x81\x02" + shifted + b"\x00\x00\x00"
        frame = frame + bytes([self._checksum(frame[2:5])])

        # Retry 25 times on invalid response:
        for i in range(25):
            self.ser.write(frame)
            r = self._get_response()
            if r is not None:
                return r
            logging.warning("Retry (%d) and flush", i)
            self.ser.reset_input_buffer()
            self.ser.reset_output_buffer()
        return None

    def _decode(self, data_bytes: bytes) -> int:
        # Convert from 7-bit packed bytes to integer:
        n = len(data_bytes)
        data = sum(
            ((b & 0x7F) << ((n - 1 - i) * 7)) for i, b in enumerate(data_bytes)
        )

        # Convert to signed 16-bit integer:
        if data & 0x8000:
            data = -0x10000 + data
        return data

    def _checksum(self, data_bytes: bytes) -> int:
        # XOR each byte:
        return reduce(lambda x, y: x ^ y, data_bytes, 0) & 0xFF

    def _get_response(self):
        # 0x01, <3 byte data>, <checksum>
        # Example: 0x01 0x03 0x7c 0x1d 0x62
        r = self.ser.read(5)
        if len(r) != 5 or r[0] != 0x01:
            logging.warning("Invalid response '%s'", r.hex())
            return None
        data = r[1:4]
        if r[4] != self._checksum(data):
            logging.warning("Incorrect checksum '%s'", r.hex())
            return None

        logging.debug("Response '%s'", data.hex())
        return self._decode(data)


if __name__ == "__main__":
    main()
