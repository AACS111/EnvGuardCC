export async function startDesktopServices({ autoStartProtection, configureProtection, stopping = () => false }) {
  if (!stopping()) await configureProtection(autoStartProtection);
}
