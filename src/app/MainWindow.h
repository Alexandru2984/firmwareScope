#pragma once

class QQmlApplicationEngine;

namespace fs {

// Registers the C++ types that the QML files import from the FirmwareScope module.
void registerQmlTypes();

// Loads the main window and replaces the one that is already open. The engine must have the "app"
// context property. Returns false if the window could not be created.
[[nodiscard]] bool loadMainWindow(QQmlApplicationEngine &engine);

} // namespace fs
