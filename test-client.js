// Test client - simulates an MDVR device sending messages to the server
const net = require('net');

const PORT = process.env.PORT || 6808;

function calcChecksum(buf) {
  let xor = 0;
  for (let i = 0; i < buf.length; i++) xor ^= buf[i];
  return xor;
}

function escape7e(buf) {
  const out = [];
  for (const b of buf) {
    if (b === 0x7e) out.push(0x7d, 0x02);
    else if (b === 0x7d) out.push(0x7d, 0x01);
    else out.push(b);
  }
  return Buffer.from(out);
}

function encodeBCD(str, len) {
  const padded = str.padStart(len * 2, '0');
  const buf = Buffer.alloc(len);
  for (let i = 0; i < len; i++) {
    buf[i] = (parseInt(padded[i * 2], 10) << 4) | parseInt(padded[i * 2 + 1], 10);
  }
  return buf;
}

let seqNum = 0;
function buildFrame(msgId, phone, body) {
  const header = Buffer.alloc(17);
  header.writeUInt16BE(msgId, 0);
  const props = (1 << 14) | (body.length & 0x03FF);
  header.writeUInt16BE(props, 2);
  header[4] = 1;
  const phoneBcd = encodeBCD(phone, 10);
  phoneBcd.copy(header, 5);
  header.writeUInt16BE(seqNum++ & 0xFFFF, 15);

  const payload = Buffer.concat([header, body]);
  const cs = calcChecksum(payload);
  const escaped = escape7e(Buffer.concat([payload, Buffer.from([cs])]));
  return Buffer.concat([Buffer.from([0x7e]), escaped, Buffer.from([0x7e])]);
}

const client = new net.Socket();
const PHONE = '00000000000012345678';

client.connect(PORT, '127.0.0.1', () => {
  console.log('Connected to server');

  // 1. Send REGISTER (msgId 0x0100)
  const regBody = Buffer.alloc(77);
  regBody.writeUInt16BE(11, 0); // Province
  regBody.writeUInt16BE(1, 2);  // County
  Buffer.from('ULV_TEST___', 'utf8').copy(regBody, 4);  // Manufacturer (11 bytes)
  Buffer.from('MODEL_TEST____________________', 'utf8').copy(regBody, 15); // Model (30 bytes)
  Buffer.from('TERMINAL_ID___________________', 'utf8').copy(regBody, 45); // Terminal ID (30 bytes)
  regBody[75] = 0; // Plate color
  regBody.write('TEST01', 76); // Plate
  console.log('Sending REGISTER...');
  client.write(buildFrame(0x0100, PHONE, regBody));

  setTimeout(() => {
    // 2. Send AUTH (msgId 0x0102)
    const authCode = '12345678';
    const authBody = Buffer.alloc(1 + authCode.length);
    authBody[0] = authCode.length;
    Buffer.from(authCode).copy(authBody, 1);
    console.log('Sending AUTH...');
    client.write(buildFrame(0x0102, PHONE, authBody));
  }, 500);

  setTimeout(() => {
    // 3. Send HEARTBEAT (msgId 0x0002)
    console.log('Sending HEARTBEAT...');
    client.write(buildFrame(0x0002, PHONE, Buffer.alloc(0)));
  }, 1000);

  setTimeout(() => {
    // 4. Send LOCATION (msgId 0x0200)
    const locBody = Buffer.alloc(40);
    locBody.writeUInt32BE(0, 0);            // alarm flags
    locBody.writeUInt32BE(0x00040003, 4);   // status: acc on, located, GPS, running
    locBody.writeUInt32BE(22570000, 8);     // lat: 22.57
    locBody.writeUInt32BE(114050000, 12);   // lon: 114.05
    locBody.writeUInt16BE(50, 16);          // altitude: 50m
    locBody.writeUInt16BE(600, 18);         // speed: 60.0 km/h
    locBody.writeUInt16BE(180, 20);         // direction: 180 degrees
    // BCD time: 26-03-17-10-30-00
    const timeBuf = encodeBCD('260317103000', 6);
    timeBuf.copy(locBody, 22);

    // Additional info: mileage
    locBody[28] = 0x01; // ID
    locBody[29] = 0x04; // length
    locBody.writeUInt32BE(12345, 30); // 1234.5 km

    // Additional info: satellites
    locBody[34] = 0x31; // ID
    locBody[35] = 0x01; // length
    locBody[36] = 12;   // 12 satellites

    // Additional info: signal
    locBody[37] = 0x30; // ID
    locBody[38] = 0x01; // length
    locBody[39] = 85;   // signal 85

    console.log('Sending LOCATION...');
    client.write(buildFrame(0x0200, PHONE, locBody));
  }, 1500);

  setTimeout(() => {
    // 5. Send transparent GPS (0x0900, type 0xF0)
    const gpsBody = Buffer.alloc(112);
    gpsBody[0] = 0xF0; // transparent type

    // GPS data starts at byte 1
    gpsBody[1] = 0;    // dataType: realtime
    gpsBody.writeUInt32BE(0, 2);           // alarm
    gpsBody.writeUInt32BE(0x00040003, 6);  // status
    gpsBody.writeUInt32BE(22570000, 10);   // lat
    gpsBody.writeUInt32BE(114050000, 14);  // lon
    gpsBody.writeUInt16BE(50, 18);         // alt
    gpsBody.writeUInt16BE(500, 20);        // speed 50km/h
    gpsBody.writeUInt16BE(90, 22);         // direction
    // HEX time
    gpsBody[24] = 26; gpsBody[25] = 3; gpsBody[26] = 17;
    gpsBody[27] = 10; gpsBody[28] = 35; gpsBody[29] = 0;
    gpsBody.writeUInt32BE(55555, 30);      // mileage
    gpsBody.writeUInt16BE(500, 34);        // fuel
    gpsBody.writeUInt32BE(0, 36);          // vehicle status
    gpsBody[40] = 75;                      // signal
    gpsBody[41] = 10;                      // satellites
    gpsBody[42] = 1;                       // driver status: have driver

    console.log('Sending TRANSPARENT GPS...');
    client.write(buildFrame(0x0900, PHONE, gpsBody));
  }, 2000);

  setTimeout(() => {
    console.log('Test complete. Closing connection.');
    client.destroy();
  }, 3000);
});

client.on('data', (data) => {
  console.log(`Received response: ${data.toString('hex')}`);
});

client.on('close', () => {
  console.log('Connection closed');
  process.exit(0);
});

client.on('error', (err) => {
  console.error('Connection error:', err.message);
  process.exit(1);
});
