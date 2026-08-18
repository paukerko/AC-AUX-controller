import * as dgram from "dgram";
import * as CryptoJS from "crypto-js";
import Homey from "homey";

const BROADLINK_PORT = 80;
const AUTH_COMMAND = 0x65;
const COMMAND = 0x6a;
const HEADER = Buffer.from("5aa5aa555aa5aa55", "hex");
const INITIAL_KEY = CryptoJS.enc.Hex.parse("097628343fe99e23765c1513accf8b02");
const INITIAL_IV = CryptoJS.enc.Hex.parse("562e17996d093d28ddb3ba695a2e6f58");
const CHECKSUM_SEED = 0xbeaf;

type CommandValue = boolean | number | string;

module.exports = class AuxAcDevice extends Homey.Device {
  private ip = "";
  private mac = Buffer.alloc(6);
  private deviceId = 0;
  private packetCount = 0x8000;
  private sessionKey = INITIAL_KEY;
  private socket?: dgram.Socket;
  private exchangeInProgress?: Promise<Buffer>;

  async onInit(): Promise<void> {
    const settings = this.getSettings() as { ip?: string; mac?: string };
    this.ip = settings.ip || "";
    if (!this.ip) {
      throw new Error("AUX AC IP address is missing");
    }

    if (settings.mac) {
      const mac = Buffer.from(settings.mac.replace(/[:-]/g, ""), "hex");
      if (mac.length === 6) this.mac = mac;
    }

    this.socket = dgram.createSocket("udp4");
    this.socket.on("error", (error) => this.error("AUX AC UDP error", error));

    await this.authenticate();

    this.registerCapabilityListener("onoff", async (value: boolean) => {
      await this.sendCommand(this.createCommandPayload("power", value));
    });
    this.registerCapabilityListener(
      "target_temperature",
      async (value: number) => {
        await this.sendCommand(
          this.createCommandPayload("target_temperature", value),
        );
      },
    );
    this.registerCapabilityListener(
      "thermostat_mode",
      async (value: string) => {
        await this.sendCommand(
          this.createCommandPayload("thermostat_mode", value),
        );
      },
    );
  }

  async authenticate(): Promise<void> {
    this.deviceId = 0;
    this.sessionKey = INITIAL_KEY;

    const payload = Buffer.alloc(0x50);
    payload.fill(0x31, 0x04, 0x14);
    payload[0x1e] = 0x01;
    payload[0x2d] = 0x01;
    Buffer.from("Test 1", "ascii").copy(payload, 0x30);

    const response = await this.sendPacket(AUTH_COMMAND, payload);
    const decrypted = this.decrypt(response.subarray(0x38));
    if (decrypted.length < 0x14) {
      throw new Error("Invalid AUX AC authentication response");
    }

    this.deviceId = decrypted.readUInt32LE(0);
    this.sessionKey = this.wordArrayFromBuffer(decrypted.subarray(4, 0x14));
  }

  async sendCommand(commandPayload: Buffer): Promise<Buffer> {
    try {
      return await this.sendPacket(COMMAND, commandPayload);
    } catch (error) {
      await this.authenticate();
      return this.sendPacket(COMMAND, commandPayload);
    }
  }

  async onDeleted(): Promise<void> {
    this.socket?.close();
    this.socket = undefined;
  }

  private createCommandPayload(
    capability: string,
    value: CommandValue,
  ): Buffer {
    return Buffer.from(JSON.stringify({ capability, value }), "utf8");
  }

  private async sendPacket(command: number, payload: Buffer): Promise<Buffer> {
    if (this.exchangeInProgress) return this.exchangeInProgress;

    this.exchangeInProgress = this.exchange(command, payload);
    try {
      return await this.exchangeInProgress;
    } finally {
      this.exchangeInProgress = undefined;
    }
  }

  private async exchange(command: number, payload: Buffer): Promise<Buffer> {
    if (!this.socket) throw new Error("AUX AC UDP socket is not initialized");
    if (payload.length > 0xffff)
      throw new Error("AUX AC command payload is too large");

    const encryptedPayload = this.encrypt(this.pad(payload));
    const packet = Buffer.alloc(0x38 + encryptedPayload.length);
    HEADER.copy(packet);
    packet.writeUInt16LE(command === AUTH_COMMAND ? 0 : 0, 0x24);
    packet.writeUInt16LE(command, 0x26);
    this.packetCount = (this.packetCount + 1) | 0x8000;
    packet.writeUInt16LE(this.packetCount & 0xffff, 0x28);
    this.mac.reverse().copy(packet, 0x2a);
    this.mac.reverse();
    packet.writeUInt32LE(this.deviceId, 0x30);
    packet.writeUInt16LE(this.checksum(payload), 0x34);
    encryptedPayload.copy(packet, 0x38);
    packet.writeUInt16LE(this.checksum(packet), 0x20);

    return new Promise<Buffer>((resolve, reject) => {
      const timer = setTimeout(() => {
        this.socket?.removeListener("message", onMessage);
        reject(new Error("AUX AC UDP request timed out"));
      }, 3000);
      const onMessage = (response: Buffer) => {
        clearTimeout(timer);
        this.socket?.removeListener("message", onMessage);
        if (response.length < 0x38) {
          reject(new Error("Invalid AUX AC UDP response"));
          return;
        }
        resolve(response);
      };
      this.socket!.once("message", onMessage);
      this.socket!.send(packet, BROADLINK_PORT, this.ip, (error) => {
        if (error) {
          clearTimeout(timer);
          this.socket?.removeListener("message", onMessage);
          reject(error);
        }
      });
    });
  }

  private encrypt(payload: Buffer): Buffer {
    const encrypted = CryptoJS.AES.encrypt(
      this.wordArrayFromBuffer(payload),
      this.sessionKey,
      {
        iv: INITIAL_IV,
        mode: CryptoJS.mode.CBC,
        padding: CryptoJS.pad.NoPadding,
      },
    );
    return this.bufferFromWordArray(encrypted.ciphertext);
  }

  private decrypt(payload: Buffer): Buffer {
    const decrypted = CryptoJS.AES.decrypt(
      {
        ciphertext: this.wordArrayFromBuffer(payload),
      } as CryptoJS.lib.CipherParams,
      this.sessionKey,
      {
        iv: INITIAL_IV,
        mode: CryptoJS.mode.CBC,
        padding: CryptoJS.pad.NoPadding,
      },
    );
    return this.bufferFromWordArray(decrypted);
  }

  private pad(payload: Buffer): Buffer {
    const padding = (16 - (payload.length % 16)) % 16;
    return Buffer.concat([payload, Buffer.alloc(padding)]);
  }

  private checksum(payload: Buffer): number {
    return payload.reduce((sum, byte) => (sum + byte) & 0xffff, CHECKSUM_SEED);
  }

  private wordArrayFromBuffer(buffer: Buffer): CryptoJS.lib.WordArray {
    const words: number[] = [];
    for (let index = 0; index < buffer.length; index += 1) {
      words[index >>> 2] =
        (words[index >>> 2] || 0) | (buffer[index] << (24 - (index % 4) * 8));
    }
    return CryptoJS.lib.WordArray.create(words, buffer.length);
  }

  private bufferFromWordArray(wordArray: CryptoJS.lib.WordArray): Buffer {
    const result = Buffer.alloc(wordArray.sigBytes);
    for (let index = 0; index < wordArray.sigBytes; index += 1) {
      result[index] =
        (wordArray.words[index >>> 2] >>> (24 - (index % 4) * 8)) & 0xff;
    }
    return result;
  }
};
