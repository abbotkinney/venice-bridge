#include <ELECHOUSE_CC1101_SRC_DRV.h>
#include <SPI.h>

const int NUM_CHANNELS = 50;
float hopTable[NUM_CHANNELS];
uint8_t packetBuf[64];
int hopIndex = 0;

void setup() {
  Serial.begin(115200);
  for (int i = 0; i < NUM_CHANNELS; i++) {
    hopTable[i] = 903.0 + (i * 0.4);
  }

  ELECHOUSE_cc1101.Init();
  ELECHOUSE_cc1101.setModulation(0);
  ELECHOUSE_cc1101.setDeviation(47.6);
  ELECHOUSE_cc1101.setDRate(100.0);
  ELECHOUSE_cc1101.setRxBW(203.1);
  ELECHOUSE_cc1101.setPA(10);
  ELECHOUSE_cc1101.setSyncMode(2);
  ELECHOUSE_cc1101.setCrc(1);
  ELECHOUSE_cc1101.setPacketLength(64);
}

void loop() {
  if (Serial.available() >= 64) {
    Serial.readBytes(packetBuf, 64);

    hopIndex = (hopIndex + 17) % NUM_CHANNELS;
    ELECHOUSE_cc1101.setMHZ(hopTable[hopIndex]);
    delayMicroseconds(500);

    ELECHOUSE_cc1101.SendData(packetBuf, 64);
    ELECHOUSE_cc1101.SetRx();
  }
}
