import { check } from "@tauri-apps/plugin-updater";
import { invoke, Resource } from "@tauri-apps/api/core";

export async function checkForUpdate() {
  const update = await check();
  return update ? { available: true, update } : { available: false };
}

export async function downloadUpdate(update) {
  update.downloadedBytes = new Resource(await invoke("download_update", { rid: update.rid }));
}

export async function installDownloadedUpdate(update, password) {
  await invoke("install_update", { rid: update.downloadedBytes.rid, password });
}
