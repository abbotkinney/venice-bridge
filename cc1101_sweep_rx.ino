#include <ELECHOUSE_CC1101_SRC_DRV.h>
#include <SPI.h>

const int NUM_CHANNELS = 50;
float hopTable[NUM_CHANNELS];
uint8_t rxBuf[64];
int scanIdx = 0;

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
  ELECHOUSE_cc1101.setSyncMode(2);
  ELECHOUSE_cc1101.setCrc(1);
  ELECHOUSE_cc1101.setPacketLength(64);
  ELECHOUSE_cc1101.SetRx();
}

void loop() {
  if (ELECHOUSE_cc1101.CheckReceiveFlag()) {
    int len = ELECHOUSE_cc1101.ReceiveData(rxBuf);
    if (len == 64 && rxBuf[0] == 'V' && rxBuf[1] == 'T') {
      Serial.write(rxBuf, 64);
      Serial.flush();
    }
    ELECHOUSE_cc1101.SetRx();
  }

  scanIdx = (scanIdx + 1) % NUM_CHANNELS;
  ELECHOUSE_cc1101.setMHZ(hopTable[scanIdx]);
  ELECHOUSE_cc1101.SetRx();
  delayMicroseconds(1500);
}
