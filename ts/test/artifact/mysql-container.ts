// A MySqlContainer that records itself when it fails (diagnose.ts).
import { MySqlContainer } from "@testcontainers/mysql";
import {
  getContainerRuntimeClient,
  Wait,
  type WaitStrategy,
} from "testcontainers";

import { record, recordingWait, type Recorded } from "./diagnose.js";

export class RecordedMySqlContainer extends MySqlContainer {
  private id: string | undefined;
  private recorded = false;

  constructor(
    image: string,
    private readonly path: string | undefined,
    ready: WaitStrategy = Wait.forListeningPorts(),
  ) {
    super(image);
    this.withWaitStrategy(
      recordingWait(ready, (container, why) => this.keep(container, why)),
    );
  }

  protected override async containerCreated(id: string): Promise<void> {
    this.id = id;
  }

  private async keep(container: Recorded, why: string): Promise<void> {
    this.recorded = true;
    await record(container, why, this.path);
  }

  /** Records the container, unless its failed start already did. */
  async recordFailure(why: string): Promise<void> {
    if (this.id === undefined || this.recorded) return;
    try {
      const client = await getContainerRuntimeClient();
      await this.keep(
        client.container.getById(this.id) as unknown as Recorded,
        why,
      );
    } catch (error) {
      process.stderr.write(`container not recorded: ${String(error)}\n`);
    }
  }

  override async start() {
    try {
      return await super.start();
    } catch (error) {
      await this.recordFailure(`start failed: ${String(error)}`);
      throw error;
    }
  }
}
