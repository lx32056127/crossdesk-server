#include "signal_negotiation.h"

bool SignalNegotiation::AccountRequest(websocketpp::connection_hdl hdl, const json& request,
                                       const std::string& source, const CredentialDispatch& dispatch) {
  const auto device = transmission_manager_->GetVerifiedDeviceId(hdl);
  const auto op = request.value("operation", "");
  const auto reply = [this, hdl, device, op](json result) {
    if (hdl.expired() || transmission_manager_->GetVerifiedDeviceId(hdl) != device) return;
    result["type"] = "account_result";
    result["self"] = device;
    result["operation"] = op;
    result["account_only"] = false;
    result["password_join_version"] = 1;
    send_msg_(hdl, std::move(result));
  };
  if (device.empty()) {
    reply({{"error","DEVICE_KEY_REQUIRED"}});
    return true;
  }
  const auto target = request.value("device", "");
  const auto label = request.value("name", "");
  if (target.size() > 128 || label.size() > 96 || label.find_first_of("\r\n") != std::string::npos ||
      label.find('\0') != std::string::npos) return false;
  if (op == "list" || op == "rename" || op == "unbind") {
    std::vector<DeviceDBManager::RevokedSession> revoked;
    if (op != "list" && (target.empty() || !device_db_manager_->ManageAccountDevice(
          device, target, op == "rename" ? std::make_optional(label) : std::nullopt, revoked))) {
      reply({{"error","DEVICE_NOT_OWNED"}});
    } else {
      for (const auto& row : revoked) {
        const auto host = transmission_manager_->GetWsHandle(row.host);
        const auto guest = transmission_manager_->GetWsHandle(row.guest, row.transmission);
        transmission_manager_->ReleaseGuestFromTransmission(row.guest, row.transmission);
        deliveries_.erase({row.transmission, row.guest});
        if (!host.expired()) send_msg_(host, {{"type","user_leave_transmission"},
            {"transmission_id",row.transmission},{"user_id",row.guest}});
        if (!guest.expired()) send_msg_(guest, {{"type","user_leave_transmission"},
            {"transmission_id",row.transmission},{"user_id",row.host}});
      }
      reply(device_db_manager_->AccountDevices(device));
    }
    return true;
  }
  if (op != "login" && op != "register") return false;
  auto name = request.value("username", "");
  const auto password = request.value("password", "");
  const auto invite = request.value("invite", "");
  if (name.empty() || name.size() > 64 || name.find_first_not_of(
        "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-") != std::string::npos ||
      password.size() < 8 || !DevicePassword::ValidInput(password) ||
      (op == "register" && (invite.size() != 32 || invite.find_first_not_of("0123456789abcdef") != std::string::npos)) ||
      (op == "login" && !invite.empty())) {
    reply({{"error","INVALID_ACCOUNT_INPUT"}});
    return true;
  }
  for (auto& c : name) if (c >= 'A' && c <= 'Z') c += 'a' - 'A';
  auto fail = json{{"type","account_result"},{"operation",op},{"error","ACCOUNT_AUTH_FAILED"}};
  const auto existing = device_db_manager_->AccountPassword(name);
  const auto key = device_db_manager_->ReadLoginPublicKey(device);
  if (!key || key->empty()) return false;
  RunCredentialWork(hdl, source, fail, [=]() -> std::function<void()> {
    std::optional<DevicePasswordRecord> record;
    const auto limited = device_auth_limiter_->Verify("account-ip:" + source, "account-name:" + name, [&] {
      if (op == "register") {
        record = DevicePassword::Hash(password);
        return !existing && record.has_value();
      }
      record = DevicePassword::Verify(existing, password);
      return existing && record.has_value();
    });
    return [=] {
      if (hdl.expired() || transmission_manager_->GetVerifiedDeviceId(hdl) != device ||
          device_db_manager_->ReadLoginPublicKey(device) != key) return;
      if (limited.authenticated && record &&
          device_db_manager_->BindAccountDevice(name, device, *record, invite, label)) {
        reply(device_db_manager_->AccountDevices(device));
      } else {
        reply({{"error","ACCOUNT_AUTH_FAILED"},{"retry_after",limited.retry_after}});
      }
    };
  }, dispatch);
  return true;
}
