const net = require('net');
const fs = require('fs');
const path = require('path');

// ─── Configuration ───────────────────────────────────────────────
const PORT = process.env.PORT || 6808;
const LOG_FILE = path.join(__dirname, 'messages.json');

// Initialize log file as JSON array
if (!fs.existsSync(LOG_FILE)) {
  fs.writeFileSync(LOG_FILE, '[]', 'utf8');
}

// ─── Message IDs ─────────────────────────────────────────────────
const MSG_ID = {
  // Device → Platform
  DEVICE_GENERAL_ACK:    0x0001,
  HEARTBEAT:             0x0002,
  REGISTER:              0x0100,
  AUTH:                   0x0102,
  LOCATION:              0x0200,
  BULK_LOCATION:         0x0704,
  MULTIMEDIA_EVENT:      0x0800,
  MULTIMEDIA_DATA:       0x0801,
  DRIVER_ID:             0x0702,
  TRANSPARENT:           0x0900,
  RESOURCE_LIST_RESP:    0x1205,
  // Platform → Device
  PLATFORM_GENERAL_ACK:  0x8001,
  REGISTER_RESP:         0x8100,
  PARAM_CONFIG:          0xB050,
  PARAM_CONFIG_RESP:     0xB051,
};

// ─── Escape / Unescape ──────────────────────────────────────────
function unescape7e(buf) {
  const out = [];
  for (let i = 0; i < buf.length; i++) {
    if (buf[i] === 0x7d && i + 1 < buf.length) {
      if (buf[i + 1] === 0x01) { out.push(0x7d); i++; }
      else if (buf[i + 1] === 0x02) { out.push(0x7e); i++; }
      else { out.push(buf[i]); }
    } else {
      out.push(buf[i]);
    }
  }
  return Buffer.from(out);
}

function escape7e(buf) {
  const out = [];
  for (let i = 0; i < buf.length; i++) {
    if (buf[i] === 0x7e) { out.push(0x7d, 0x02); }
    else if (buf[i] === 0x7d) { out.push(0x7d, 0x01); }
    else { out.push(buf[i]); }
  }
  return Buffer.from(out);
}

// ─── Checksum (XOR all bytes) ────────────────────────────────────
function calcChecksum(buf) {
  let xor = 0;
  for (let i = 0; i < buf.length; i++) xor ^= buf[i];
  return xor;
}

// ─── BCD decode ──────────────────────────────────────────────────
function decodeBCD(buf, offset, length) {
  let str = '';
  for (let i = 0; i < length; i++) {
    const byte = buf[offset + i];
    str += ((byte >> 4) & 0x0f).toString();
    str += (byte & 0x0f).toString();
  }
  return str;
}

// ─── Parse header (JTT808-2019 style, version=1) ────────────────
function parseHeader(buf) {
  const msgId = buf.readUInt16BE(0);
  const props = buf.readUInt16BE(2);
  const protocolVersion = buf[4];
  const phone = decodeBCD(buf, 5, 10);
  const seqNum = buf.readUInt16BE(15);

  const bodyLen = props & 0x03FF;
  const encrypted = (props >> 10) & 0x07;
  const isMultiPacket = (props >> 13) & 0x01;

  let headerLen = 17;
  let totalPackets = 0, packetSeq = 0;
  if (isMultiPacket) {
    totalPackets = buf.readUInt16BE(17);
    packetSeq = buf.readUInt16BE(19);
    headerLen = 21;
  }

  return {
    msgId, props, protocolVersion, phone, seqNum,
    bodyLen, encrypted, isMultiPacket,
    totalPackets, packetSeq, headerLen
  };
}

// ─── Parse alarm flags (Table 3.5.3) ─────────────────────────────
function parseAlarmFlags(val) {
  const alarms = [];
  if (val & (1 << 0))  alarms.push('SOS');
  if (val & (1 << 1))  alarms.push('overspeed');
  if (val & (1 << 2))  alarms.push('fatigue_driving');
  if (val & (1 << 4))  alarms.push('gnss_module_failure');
  if (val & (1 << 5))  alarms.push('gnss_antenna_disconnected');
  if (val & (1 << 6))  alarms.push('gnss_antenna_short');
  if (val & (1 << 8))  alarms.push('main_power_off');
  if (val & (1 << 14)) alarms.push('fatigue_warning');
  if (val & (1 << 18)) alarms.push('overtime_driving');
  if (val & (1 << 19)) alarms.push('overtime_parking');
  if (val & (1 << 29)) alarms.push('collision');
  return alarms;
}

// ─── Parse status bits (Table 3.5.4) ─────────────────────────────
function parseStatusBits(val) {
  return {
    acc:        !!(val & (1 << 0)),
    located:    !!(val & (1 << 1)),
    southLat:   !!(val & (1 << 2)),
    westLon:    !!(val & (1 << 3)),
    door1Open:  !!(val & (1 << 13)),
    door2Open:  !!(val & (1 << 14)),
    door3Open:  !!(val & (1 << 15)),
    door4Open:  !!(val & (1 << 16)),
    gps:        !!(val & (1 << 18)),
    beidou:     !!(val & (1 << 19)),
    glonass:    !!(val & (1 << 20)),
    galileo:    !!(val & (1 << 21)),
    running:    !!(val & (1 << 22)),
  };
}

// ─── Parse BCD time "YY MM DD hh mm ss" ──────────────────────────
function parseBCDTime(buf, offset) {
  const yy = decodeBCD(buf, offset, 1);
  const mm = decodeBCD(buf, offset + 1, 1);
  const dd = decodeBCD(buf, offset + 2, 1);
  const hh = decodeBCD(buf, offset + 3, 1);
  const mi = decodeBCD(buf, offset + 4, 1);
  const ss = decodeBCD(buf, offset + 5, 1);
  return `20${yy}-${mm}-${dd} ${hh}:${mi}:${ss}`;
}

// ─── Parse HEX time "YY MM DD hh mm ss" ─────────────────────────
function parseHEXTime(buf, offset) {
  const yy = buf[offset].toString().padStart(2, '0');
  const mm = buf[offset + 1].toString().padStart(2, '0');
  const dd = buf[offset + 2].toString().padStart(2, '0');
  const hh = buf[offset + 3].toString().padStart(2, '0');
  const mi = buf[offset + 4].toString().padStart(2, '0');
  const ss = buf[offset + 5].toString().padStart(2, '0');
  return `20${yy}-${mm}-${dd} ${hh}:${mi}:${ss}`;
}

// ─── Parse Location Basic Info (Table 3.5.2) ─────────────────────
function parseLocationBasic(buf, offset) {
  const alarmRaw = buf.readUInt32BE(offset);
  const statusRaw = buf.readUInt32BE(offset + 4);
  const latRaw = buf.readUInt32BE(offset + 8);
  const lonRaw = buf.readUInt32BE(offset + 12);
  const altitude = buf.readUInt16BE(offset + 16);
  const speedRaw = buf.readUInt16BE(offset + 18);
  const direction = buf.readUInt16BE(offset + 20);
  const time = parseBCDTime(buf, offset + 22);

  const status = parseStatusBits(statusRaw);
  let lat = latRaw / 1e6;
  let lon = lonRaw / 1e6;
  if (status.southLat) lat = -lat;
  if (status.westLon) lon = -lon;

  return {
    alarms: parseAlarmFlags(alarmRaw),
    alarmRaw,
    status,
    statusRaw,
    latitude: lat,
    longitude: lon,
    altitude,
    speed: speedRaw / 10, // km/h
    direction,
    time,
    _bytesConsumed: 28,
  };
}

// ─── Parse Location Additional Info (Table 3.5.5/3.5.6) ──────────
function parseLocationAdditional(buf, offset, endOffset) {
  const extras = {};
  let pos = offset;
  while (pos + 2 <= endOffset) {
    const id = buf[pos];
    const len = buf[pos + 1];
    pos += 2;
    if (pos + len > endOffset) break;

    switch (id) {
      case 0x01: extras.mileage = buf.readUInt32BE(pos) / 10; break;       // km
      case 0x02: extras.fuelQuantity = buf.readUInt16BE(pos) / 10; break;   // L
      case 0x03: extras.tachSpeed = buf.readUInt16BE(pos) / 10; break;      // km/h
      case 0x14: extras.videoAlarm = buf.readUInt32BE(pos); break;
      case 0x15: extras.videoSignalLoss = buf.readUInt32BE(pos); break;
      case 0x17: extras.memoryFault = buf.readUInt16BE(pos); break;
      case 0x25: extras.extVehicleSignal = buf.readUInt32BE(pos); break;
      case 0x2A: extras.ioStatus = buf.readUInt16BE(pos); break;
      case 0x30: extras.signalStrength = buf[pos]; break;
      case 0x31: extras.satellites = buf[pos]; break;
      case 0xEC: extras.auxFuel = buf.readUInt16BE(pos) / 10; break;
      case 0xEF: extras.mdvrStatus = buf.slice(pos, pos + len).toString('hex'); break;
      case 0x64: extras.adasAlarm = buf.slice(pos, pos + len).toString('hex'); break;
      case 0x65: extras.dsmAlarm = buf.slice(pos, pos + len).toString('hex'); break;
      case 0x67: extras.bsdAlarm = buf.slice(pos, pos + len).toString('hex'); break;
      default:   extras[`extra_0x${id.toString(16)}`] = buf.slice(pos, pos + len).toString('hex');
    }
    pos += len;
  }
  return extras;
}

// ─── Parse transparent GPS data (Table 3.10.3) ───────────────────
function parseTransparentGPS_F0(buf) {
  if (buf.length < 42) return { raw: buf.toString('hex'), error: 'too_short' };

  const dataType = buf[0];
  const alarmRaw = buf.readUInt32BE(1);
  const statusRaw = buf.readUInt32BE(5);
  const latRaw = buf.readUInt32BE(9);
  const lonRaw = buf.readUInt32BE(13);
  const altitude = buf.readUInt16BE(17);
  const speedRaw = buf.readUInt16BE(19);
  const direction = buf.readUInt16BE(21);
  const time = parseHEXTime(buf, 23);
  const mileage = buf.readUInt32BE(29) / 10;
  const fuelQuantity = buf.readUInt16BE(33) / 10;
  const vehicleStatus = buf.readUInt32BE(35);
  const signalStrength = buf[39];
  const satellites = buf[40];
  const driverStatus = buf[41];

  const status = parseStatusBits(statusRaw);
  let lat = latRaw / 1e6;
  let lon = lonRaw / 1e6;
  if (status.southLat) lat = -lat;
  if (status.westLon) lon = -lon;

  const result = {
    dataType: ['realtime', 'supplement', 'alarm_realtime', 'alarm_supplement'][dataType] || dataType,
    alarms: parseAlarmFlags(alarmRaw),
    status,
    latitude: lat,
    longitude: lon,
    altitude,
    speed: speedRaw / 10,
    direction,
    time,
    mileage,
    fuelQuantity,
    vehicleStatus,
    signalStrength,
    satellites,
    driverStatus,
  };

  // Parse driver name if long enough
  if (buf.length >= 74) {
    result.driverName = buf.slice(42, 74).toString('utf8').replace(/\0+$/, '');
  }
  if (buf.length >= 98) {
    result.driverLicense = buf.slice(74, 98).toString('utf8').replace(/\0+$/, '');
  }

  return result;
}

// ─── Parse transparent GPS data (Table 3.10.6) ───────────────────
function parseTransparentGPS_F1(buf) {
  if (buf.length < 31) return { raw: buf.toString('hex'), error: 'too_short' };

  const dataType = buf[0];
  const alarmRaw = buf.readUInt32BE(1);
  const statusRaw = buf.readUInt32BE(5);
  const latRaw = buf.readUInt32BE(9);
  const lonRaw = buf.readUInt32BE(13);
  const altitude = buf.readUInt16BE(17);
  const speedRaw = buf.readUInt16BE(19);
  const direction = buf.readUInt16BE(21);
  const time = parseHEXTime(buf, 23);
  const mileage = buf.readUInt32BE(29) / 10;

  const status = parseStatusBits(statusRaw);
  let lat = latRaw / 1e6;
  let lon = lonRaw / 1e6;
  if (status.southLat) lat = -lat;
  if (status.westLon) lon = -lon;

  const result = {
    dataType: ['realtime', 'supplement', 'alarm_realtime', 'alarm_supplement'][dataType] || dataType,
    alarms: parseAlarmFlags(alarmRaw),
    status,
    latitude: lat,
    longitude: lon,
    altitude,
    speed: speedRaw / 10,
    direction,
    time,
    mileage,
  };

  // Fuel sensor data at offset 33
  if (buf.length >= 46) {
    result.fuelSensorStatus = buf[33];
    result.fuel = buf.readUInt16BE(35);
    result.signalStrength = buf[37];
    result.softwareCode = buf[38];
    result.validSignal = buf[39];
    result.tangentAngle = buf[40];
    result.firmwareVersion = buf.readUInt16BE(41);
    const tempRaw = buf.readUInt16BE(43);
    result.temperature = ((tempRaw - 400) * 0.1).toFixed(1) + '°C';
    result.checkCode = buf[45];
  }

  return result;
}

// ─── Build platform general ACK ──────────────────────────────────
function buildPlatformAck(phone, replySeqNum, replyMsgId, result) {
  // Message body: replySeqNum(2) + replyMsgId(2) + result(1)
  const body = Buffer.alloc(5);
  body.writeUInt16BE(replySeqNum, 0);
  body.writeUInt16BE(replyMsgId, 2);
  body[4] = result;

  return buildMessage(MSG_ID.PLATFORM_GENERAL_ACK, phone, body);
}

// ─── Build registration response ─────────────────────────────────
function buildRegisterResponse(phone, replySeqNum, result, authCode) {
  const authBuf = Buffer.from(authCode, 'utf8');
  const body = Buffer.alloc(3 + authBuf.length);
  body.writeUInt16BE(replySeqNum, 0);
  body[2] = result;
  authBuf.copy(body, 3);
  return buildMessage(MSG_ID.REGISTER_RESP, phone, body);
}

// ─── Build a complete message frame ──────────────────────────────
let platformSeqNum = 0;
function buildMessage(msgId, phone, body) {
  // Header: msgId(2) + props(2) + version(1) + phone(10) + seqNum(2) = 17
  const header = Buffer.alloc(17);
  header.writeUInt16BE(msgId, 0);

  const bodyLen = body.length;
  // props: version ID bit 14 = 1, body length in bits 0-9
  const props = (1 << 14) | (bodyLen & 0x03FF);
  header.writeUInt16BE(props, 2);
  header[4] = 1; // protocol version

  // Encode phone as BCD
  const phoneStr = phone.replace(/^0+/, '').padStart(20, '0');
  for (let i = 0; i < 10; i++) {
    const hi = parseInt(phoneStr[i * 2], 10);
    const lo = parseInt(phoneStr[i * 2 + 1], 10);
    header[5 + i] = (hi << 4) | lo;
  }

  header.writeUInt16BE(platformSeqNum++ & 0xFFFF, 15);

  // Combine header + body
  const payload = Buffer.concat([header, body]);
  const checksum = calcChecksum(payload);

  // Escape and frame
  const escaped = escape7e(Buffer.concat([payload, Buffer.from([checksum])]));
  return Buffer.concat([Buffer.from([0x7e]), escaped, Buffer.from([0x7e])]);
}

// ─── Save message to JSON log ────────────────────────────────────
function saveMessage(record) {
  try {
    let messages = [];
    const raw = fs.readFileSync(LOG_FILE, 'utf8');
    if (raw.trim()) messages = JSON.parse(raw);
    messages.push(record);
    fs.writeFileSync(LOG_FILE, JSON.stringify(messages, null, 2), 'utf8');
  } catch (err) {
    console.error('Error saving message:', err.message);
  }
}

// ─── Process a single parsed message ─────────────────────────────
function processMessage(header, body, socket) {
  const { msgId, phone, seqNum } = header;
  const msgIdHex = '0x' + msgId.toString(16).padStart(4, '0');
  const now = new Date().toISOString();

  let record = {
    receivedAt: now,
    msgId: msgIdHex,
    phone,
    seqNum,
  };

  switch (msgId) {
    case MSG_ID.HEARTBEAT: {
      console.log(`[${now}] HEARTBEAT from ${phone}`);
      record.type = 'heartbeat';
      const ack = buildPlatformAck(phone, seqNum, msgId, 0);
      socket.write(ack);
      break;
    }

    case MSG_ID.REGISTER: {
      console.log(`[${now}] REGISTER from ${phone}`);
      if (body.length >= 76) {
        const manufacturerId = body.slice(4, 15).toString('utf8').replace(/\0+$/, '');
        const terminalModel = body.slice(15, 45).toString('utf8').replace(/\0+$/, '');
        const terminalId = body.slice(45, 75).toString('utf8').replace(/\0+$/, '');
        const plateColor = body[75];
        const plate = body.length > 76 ? body.slice(76).toString('utf8').replace(/\0+$/, '') : '';
        record.type = 'register';
        record.manufacturerId = manufacturerId;
        record.terminalModel = terminalModel;
        record.terminalId = terminalId;
        record.plateColor = plateColor;
        record.plate = plate;
      } else {
        record.type = 'register';
        record.raw = body.toString('hex');
      }
      // Respond with success + auth code
      const authCode = phone.replace(/^0+/, '') || 'default';
      const resp = buildRegisterResponse(phone, seqNum, 0, authCode);
      socket.write(resp);
      break;
    }

    case MSG_ID.AUTH: {
      console.log(`[${now}] AUTH from ${phone}`);
      record.type = 'auth';
      if (body.length >= 1) {
        const authLen = body[0];
        record.authCode = body.slice(1, 1 + authLen).toString('utf8');
      }
      const ack = buildPlatformAck(phone, seqNum, msgId, 0);
      socket.write(ack);
      break;
    }

    case MSG_ID.LOCATION: {
      const loc = parseLocationBasic(body, 0);
      const extras = parseLocationAdditional(body, 28, body.length);
      console.log(`[${now}] LOCATION from ${phone}: lat=${loc.latitude}, lon=${loc.longitude}, speed=${loc.speed}km/h, time=${loc.time}`);
      record.type = 'location';
      record.location = loc;
      delete record.location._bytesConsumed;
      record.extras = extras;
      const ack = buildPlatformAck(phone, seqNum, msgId, 0);
      socket.write(ack);
      break;
    }

    case MSG_ID.BULK_LOCATION: {
      console.log(`[${now}] BULK_LOCATION from ${phone}`);
      record.type = 'bulk_location';
      record.locations = [];
      if (body.length >= 3) {
        const count = body.readUInt16BE(0);
        const dataType = body[2];
        let pos = 3;
        for (let i = 0; i < count && pos + 2 < body.length; i++) {
          const itemLen = body.readUInt16BE(pos);
          pos += 2;
          if (pos + itemLen > body.length) break;
          const itemBuf = body.slice(pos, pos + itemLen);
          const loc = parseLocationBasic(itemBuf, 0);
          delete loc._bytesConsumed;
          const extras = parseLocationAdditional(itemBuf, 28, itemBuf.length);
          record.locations.push({ ...loc, extras });
          pos += itemLen;
        }
      }
      const ack = buildPlatformAck(phone, seqNum, msgId, 0);
      socket.write(ack);
      break;
    }

    case MSG_ID.TRANSPARENT: {
      const transparentType = body[0];
      const transparentData = body.slice(1);
      console.log(`[${now}] TRANSPARENT type=0x${transparentType.toString(16)} from ${phone} (${transparentData.length} bytes)`);

      record.type = 'transparent';
      record.transparentType = '0x' + transparentType.toString(16).padStart(2, '0');

      if (transparentType === 0xF0) {
        record.gpsData = parseTransparentGPS_F0(transparentData);
      } else if (transparentType === 0xF1) {
        record.gpsData = parseTransparentGPS_F1(transparentData);
      } else if (transparentType === 0x41) {
        // OBD data - string starting with $OBD-RT:
        record.obdData = transparentData.toString('utf8');
      } else if (transparentType === 0xF3) {
        // ULV transparent data
        record.ulvData = transparentData.toString('hex');
      } else {
        record.data = transparentData.toString('hex');
      }
      const ack = buildPlatformAck(phone, seqNum, msgId, 0);
      socket.write(ack);
      break;
    }

    case MSG_ID.MULTIMEDIA_EVENT: {
      console.log(`[${now}] MULTIMEDIA_EVENT from ${phone}`);
      record.type = 'multimedia_event';
      if (body.length >= 8) {
        record.mediaId = body.readUInt32BE(0);
        record.mediaType = ['image', 'audio', 'video'][body[4]] || body[4];
        record.mediaFormat = body[5] === 0 ? 'JPEG' : body[5];
        record.eventCode = body[6];
        record.channelId = body[7];
      }
      const ack = buildPlatformAck(phone, seqNum, msgId, 0);
      socket.write(ack);
      break;
    }

    case MSG_ID.DRIVER_ID: {
      console.log(`[${now}] DRIVER_ID from ${phone}`);
      record.type = 'driver_identity';
      if (body.length >= 7) {
        record.driverStatus = body[0] === 1 ? 'card_inserted' : 'card_removed';
        record.time = parseBCDTime(body, 1);
      }
      const ack = buildPlatformAck(phone, seqNum, msgId, 0);
      socket.write(ack);
      break;
    }

    case MSG_ID.DEVICE_GENERAL_ACK: {
      console.log(`[${now}] DEVICE_ACK from ${phone}`);
      record.type = 'device_ack';
      if (body.length >= 5) {
        record.replySeqNum = body.readUInt16BE(0);
        record.replyMsgId = '0x' + body.readUInt16BE(2).toString(16).padStart(4, '0');
        record.result = ['success', 'failure', 'message_error', 'not_supported'][body[4]] || body[4];
      }
      break; // No response needed for an ACK
    }

    case MSG_ID.PARAM_CONFIG_RESP: {
      console.log(`[${now}] PARAM_CONFIG_RESP from ${phone}`);
      record.type = 'param_config_response';
      if (body.length >= 6) {
        record.replySeqNum = body.readUInt16BE(0);
        const paramLen = body.readUInt32BE(2);
        const jsonStr = body.slice(6, 6 + paramLen).toString('utf8');
        try {
          record.params = JSON.parse(jsonStr);
        } catch {
          record.paramsRaw = jsonStr;
        }
      }
      break;
    }

    default: {
      console.log(`[${now}] UNKNOWN msgId=${msgIdHex} from ${phone} (${body.length} bytes)`);
      record.type = 'unknown';
      record.raw = body.toString('hex');
      // Still ACK so device doesn't retry
      const ack = buildPlatformAck(phone, seqNum, msgId, 0);
      socket.write(ack);
      break;
    }
  }

  saveMessage(record);
  return record;
}

// ─── Extract framed messages from buffer ─────────────────────────
function extractMessages(buffer) {
  const messages = [];
  let i = 0;

  while (i < buffer.length) {
    // Find start 0x7e
    if (buffer[i] !== 0x7e) { i++; continue; }

    // Find end 0x7e
    let j = i + 1;
    while (j < buffer.length && buffer[j] !== 0x7e) j++;
    if (j >= buffer.length) break; // Incomplete, wait for more data

    // Extract the content between the two 0x7e markers
    const inner = buffer.slice(i + 1, j);
    if (inner.length > 0) {
      messages.push(inner);
    }

    i = j + 1;
  }

  return { messages, remaining: buffer.slice(i) };
}

// ─── TCP Server ──────────────────────────────────────────────────
const server = net.createServer((socket) => {
  const addr = `${socket.remoteAddress}:${socket.remotePort}`;
  console.log(`[CONNECT] ${addr}`);

  let buffer = Buffer.alloc(0);

  socket.on('data', (data) => {
    buffer = Buffer.concat([buffer, data]);

    const { messages, remaining } = extractMessages(buffer);
    buffer = remaining;

    for (const rawMsg of messages) {
      try {
        // Unescape
        const unescaped = unescape7e(rawMsg);
        if (unescaped.length < 18) {
          console.log(`[WARN] Message too short (${unescaped.length} bytes) from ${addr}`);
          continue;
        }

        // Verify checksum
        const payload = unescaped.slice(0, unescaped.length - 1);
        const receivedChecksum = unescaped[unescaped.length - 1];
        const calculatedChecksum = calcChecksum(payload);
        if (receivedChecksum !== calculatedChecksum) {
          console.log(`[WARN] Checksum mismatch from ${addr}: got 0x${receivedChecksum.toString(16)}, expected 0x${calculatedChecksum.toString(16)}`);
          continue;
        }

        // Parse header
        const header = parseHeader(payload);
        const body = payload.slice(header.headerLen, header.headerLen + header.bodyLen);

        processMessage(header, body, socket);
      } catch (err) {
        console.error(`[ERROR] Failed to process message from ${addr}:`, err.message);
      }
    }
  });

  socket.on('close', () => console.log(`[DISCONNECT] ${addr}`));
  socket.on('error', (err) => console.error(`[SOCKET ERROR] ${addr}: ${err.message}`));
});

server.on('error', (err) => {
  console.error('[SERVER ERROR]', err.message);
});

server.listen(PORT, '0.0.0.0', () => {
  console.log(`ULV/JTT808 Server listening on port ${PORT}`);
  console.log(`Messages will be saved to ${LOG_FILE}`);
  console.log(`Set this machine's IP and port ${PORT} in your MDVR device.`);
});
