// Package launcher is the Windows service the MSI installs. Running as
// LocalSystem, it starts the certssh agent (certsshw.exe, no console window)
// as each signed-in user, in that user's session and with their environment,
// and starts it again if it exits. It holds no keys or tokens itself.
package launcher
