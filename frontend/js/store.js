// Minimal persistent client state (active scan, cached user, cached scan list).
const KEY_SCAN = "sentinel_active_scan";

export const store = {
  user: null,
  scans: [],
  scansLoadedAt: 0,
  activeScan: localStorage.getItem(KEY_SCAN) || null,

  setUser(user) {
    this.user = user;
    const name = document.getElementById("user-name");
    const role = document.getElementById("user-role");
    const avatar = document.getElementById("user-avatar");
    if (name && user) name.textContent = user.username;
    if (role && user) role.textContent = user.role;
    if (avatar && user) avatar.textContent = (user.username || "?").slice(0, 1).toUpperCase();
  },

  setActiveScan(uuid) {
    this.activeScan = uuid || null;
    if (uuid) localStorage.setItem(KEY_SCAN, uuid);
    else localStorage.removeItem(KEY_SCAN);
  },

  async refreshScans(force = false) {
    const { api } = await import("./api.js");
    if (!force && Date.now() - this.scansLoadedAt < 4000 && this.scans.length) return this.scans;
    const data = await api.get("/api/scans?page_size=60");
    this.scans = data.items || [];
    this.scansLoadedAt = Date.now();
    if (!this.activeScan && this.scans.length) this.setActiveScan(this.scans[0].uuid);
    if (this.activeScan && !this.scans.find((s) => s.uuid === this.activeScan) && this.scans.length) {
      this.setActiveScan(this.scans[0].uuid);
    }
    return this.scans;
  },

  activeScanRecord() {
    return this.scans.find((scan) => scan.uuid === this.activeScan) || null;
  },
};
