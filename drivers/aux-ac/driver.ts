import Homey from "homey";
import PairSession from "homey/lib/PairSession";

class AuxAcDriver extends Homey.Driver {
  async onInit(): Promise<void> {
    this.log("AUX AC Driver has been initialized");
  }

  async onPair(session: PairSession): Promise<void> {
    session.setHandler("list_devices", async () => {
      return [];
    });

    session.setHandler(
      "save_device_data",
      async (data: { ip: string; mac?: string }) => {
        this.log("Saving device with IP:", data.ip);

        return {
          name: "AUX AC",
          data: {
            id: data.mac || "aux-ac-" + Date.now(),
          },
          settings: {
            ip: data.ip,
            mac: data.mac || "",
          },
        };
      },
    );
  }
}

module.exports = AuxAcDriver;
