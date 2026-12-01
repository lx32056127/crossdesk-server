#include "device_db_manager.h"

#include <openssl/rand.h>
#include <openssl/sha.h>
#include <array>
#include <memory>
#include <stdexcept>

namespace {
class Statement {
 public:
  Statement(sqlite3* db, const char* sql) {
    sqlite3_stmt* raw = nullptr;
    if (sqlite3_prepare_v2(db, sql, -1, &raw, nullptr) != SQLITE_OK)
      throw std::runtime_error("Cannot prepare account query");
    stmt_.reset(raw);
  }
  void Bind(int index, const std::string& value) {
    if (sqlite3_bind_text(stmt_.get(), index, value.data(), static_cast<int>(value.size()),
                          SQLITE_TRANSIENT) != SQLITE_OK)
      throw std::runtime_error("Cannot bind account query");
  }
  void Bind(int index, int value) {
    if (sqlite3_bind_int(stmt_.get(), index, value) != SQLITE_OK)
      throw std::runtime_error("Cannot bind account query");
  }
  bool Row() {
    const int rc = sqlite3_step(stmt_.get());
    if (rc == SQLITE_ROW) return true;
    if (rc != SQLITE_DONE) throw std::runtime_error("Account query failed");
    return false;
  }
  std::string Text(int i) const {
    const auto* text = sqlite3_column_text(stmt_.get(), i);
    return text ? reinterpret_cast<const char*>(text) : "";
  }
  int64_t Number(int i) const { return sqlite3_column_int64(stmt_.get(), i); }
  bool Flag(int i) const { return sqlite3_column_int(stmt_.get(), i) != 0; }
 private:
  std::unique_ptr<sqlite3_stmt, decltype(&sqlite3_finalize)> stmt_{nullptr, sqlite3_finalize};
};

void Exec(sqlite3* db, const char* sql) {
  if (sqlite3_exec(db, sql, nullptr, nullptr, nullptr) != SQLITE_OK)
    throw std::runtime_error("Cannot update account database");
}

std::string Hex(const unsigned char* data, size_t size) {
  constexpr char digits[] = "0123456789abcdef";
  std::string result;
  for (size_t i = 0; i < size; ++i) {
    result.push_back(digits[data[i] >> 4]);
    result.push_back(digits[data[i] & 15]);
  }
  return result;
}
std::string Digest(const std::string& data) {
  std::array<unsigned char, SHA256_DIGEST_LENGTH> out{};
  SHA256(reinterpret_cast<const unsigned char*>(data.data()), data.size(), out.data());
  return Hex(out.data(), out.size());
}
}  // namespace

void DeviceDBManager::InitAccounts() {
  Exec(db_, "CREATE TABLE IF NOT EXISTS accounts(name TEXT PRIMARY KEY COLLATE NOCASE,"
            "salt TEXT NOT NULL,hash TEXT NOT NULL);"
            "CREATE TABLE IF NOT EXISTS account_invites(digest TEXT PRIMARY KEY,expires INTEGER NOT NULL,remaining INTEGER NOT NULL DEFAULT 1);"
            "CREATE TABLE IF NOT EXISTS account_devices(device TEXT PRIMARY KEY,owner TEXT NOT NULL "
            "COLLATE NOCASE,key TEXT NOT NULL,label TEXT NOT NULL);"
            "CREATE INDEX IF NOT EXISTS account_devices_owner ON account_devices(owner);"
            "CREATE TRIGGER IF NOT EXISTS account_device_deleted AFTER DELETE ON devices BEGIN "
            "DELETE FROM account_devices WHERE device=OLD.device_id; END;"
            "CREATE TRIGGER IF NOT EXISTS account_key_changed AFTER UPDATE OF login_public_key ON devices "
            "WHEN OLD.login_public_key IS NOT NEW.login_public_key BEGIN "
            "DELETE FROM account_devices WHERE device=OLD.device_id; END;");
}

std::string DeviceDBManager::CreateAccountInvite(int max_uses) {
  if (max_uses < 1) throw std::invalid_argument("Invalid invite quantity");
  std::array<unsigned char, 16> random{};
  if (RAND_priv_bytes(random.data(), random.size()) != 1)
    throw std::runtime_error("Cannot generate invite");
  const auto code = Hex(random.data(), random.size());
  std::lock_guard<std::recursive_mutex> lock(db_mutex_);
  Exec(db_, "DELETE FROM account_invites WHERE expires<=unixepoch() OR remaining=0");
  Statement insert(db_, "INSERT INTO account_invites(digest,expires,remaining) VALUES(?1,unixepoch()+86400,?2)");
  insert.Bind(1, Digest(code));
  insert.Bind(2, max_uses);
  insert.Row();
  return code;
}

nlohmann::json DeviceDBManager::ListAccountInvites() {
  std::lock_guard<std::recursive_mutex> lock(db_mutex_);
  Statement query(db_, "SELECT digest,expires,remaining FROM account_invites "
                       "WHERE remaining>0 AND expires>unixepoch() ORDER BY expires DESC,rowid DESC");
  auto items = nlohmann::json::array();
  while (query.Row()) {
    items.push_back({{"id", query.Text(0)}, {"expires", query.Number(1)}, {"remaining", query.Number(2)}});
  }
  return items;
}

bool DeviceDBManager::RevokeAccountInvite(const std::string& id) {
  std::lock_guard<std::recursive_mutex> lock(db_mutex_);
  Statement remove(db_, "DELETE FROM account_invites WHERE digest=?1 AND expires>unixepoch() AND remaining>0");
  remove.Bind(1, id);
  remove.Row();
  return sqlite3_changes(db_) == 1;
}

std::optional<DevicePasswordRecord> DeviceDBManager::AccountPassword(const std::string& name) {
  std::lock_guard<std::recursive_mutex> lock(db_mutex_);
  Statement read(db_, "SELECT salt,hash FROM accounts WHERE name=?1");
  read.Bind(1, name);
  if (!read.Row()) return std::nullopt;
  return DevicePasswordRecord{read.Text(0), read.Text(1)};
}

bool DeviceDBManager::BindAccountDevice(const std::string& name, const std::string& device,
    const DevicePasswordRecord& password, const std::string& invite, const std::string& label) {
  std::lock_guard<std::recursive_mutex> lock(db_mutex_);
  Exec(db_, "BEGIN IMMEDIATE");
  try {
    const bool accepted = [&] {
      if (!invite.empty()) {
        Statement consume(db_, "UPDATE account_invites SET remaining=remaining-1 WHERE digest=?1 AND remaining>0 AND expires>unixepoch()");
        consume.Bind(1, Digest(invite));
        consume.Row();
        if (sqlite3_changes(db_) != 1) return false;
        Statement create(db_, "INSERT OR IGNORE INTO accounts VALUES(?1,?2,?3)");
        create.Bind(1, name); create.Bind(2, password.salt); create.Bind(3, password.hash);
        create.Row();
        if (sqlite3_changes(db_) != 1) return false;
      }
      // Recheck the verified password record and device identity in the same transaction.
      Statement bind(db_, "INSERT INTO account_devices(device,owner,key,label) "
          "SELECT d.device_id,a.name,d.login_public_key,?5 FROM devices d, accounts a "
          "WHERE d.device_id=?1 AND d.login_public_key<>'' AND a.name=?2 AND a.salt=?3 AND a.hash=?4 "
          "ON CONFLICT(device) DO UPDATE SET key=excluded.key WHERE owner=excluded.owner AND key=excluded.key");
      bind.Bind(1, device); bind.Bind(2, name); bind.Bind(3, password.salt);
      bind.Bind(4, password.hash); bind.Bind(5, label);
      bind.Row();
      return sqlite3_changes(db_) == 1;
    }();
    Exec(db_, accepted ? "COMMIT" : "ROLLBACK");
    return accepted;
  } catch (...) {
    sqlite3_exec(db_, "ROLLBACK", nullptr, nullptr, nullptr);
    throw;
  }
}

nlohmann::json DeviceDBManager::AccountDevices(const std::string& device) {
  std::lock_guard<std::recursive_mutex> lock(db_mutex_);
  Statement query(db_, "SELECT a.owner,a.device,COALESCE(NULLIF(a.label,''),p.device_name,''),COALESCE(p.online,0) "
      "FROM account_devices a LEFT JOIN device_presence p ON p.device_id=a.device "
      "WHERE a.owner=(SELECT owner FROM account_devices WHERE device=?1) ORDER BY a.label,a.device");
  query.Bind(1, device);
  nlohmann::json result = {{"account",""},{"devices",nlohmann::json::array()}};
  while (query.Row()) {
    result["account"] = query.Text(0);
    result["devices"].push_back({{"id",query.Text(1)},{"name",query.Text(2)},{"online",query.Flag(3)}});
  }
  return result;
}

bool DeviceDBManager::ManageAccountDevice(const std::string& source, const std::string& target,
                                         const std::optional<std::string>& new_label,
                                         std::vector<RevokedSession>& revoked) {
  std::lock_guard<std::recursive_mutex> lock(db_mutex_);
  revoked.clear();
  if (new_label) {
    Statement update(db_, "UPDATE account_devices SET label=?3 WHERE device=?2 AND "
                          "owner=(SELECT owner FROM account_devices WHERE device=?1)");
    update.Bind(1, source); update.Bind(2, target); update.Bind(3, *new_label);
    update.Row();
    return sqlite3_changes(db_) == 1;
  }
  Exec(db_, "BEGIN IMMEDIATE");
  try {
    Statement sessions(db_, "SELECT s.transmission_id,s.host_id,s.guest_id "
        "FROM remote_control_sessions s JOIN account_devices h ON h.device=s.normalized_host_id "
        "JOIN account_devices g ON g.device=s.normalized_guest_id AND g.owner=h.owner "
        "WHERE h.owner=(SELECT owner FROM account_devices WHERE device=?1) "
        "AND (h.device=?2 OR g.device=?2)");
    sessions.Bind(1, source); sessions.Bind(2, target);
    while (sessions.Row()) revoked.push_back({sessions.Text(0),sessions.Text(1),sessions.Text(2)});
    Statement remove(db_, "DELETE FROM account_devices WHERE device=?2 AND "
                          "owner=(SELECT owner FROM account_devices WHERE device=?1)");
    remove.Bind(1, source); remove.Bind(2, target); remove.Row();
    const bool changed = sqlite3_changes(db_) == 1;
    for (const auto& row : revoked) {
      if (!EndRemoteControlSession(row.transmission, row.host, row.guest))
        throw std::runtime_error("Cannot revoke device session");
    }
    Exec(db_, "COMMIT");
    return changed;
  } catch (...) {
    sqlite3_exec(db_, "ROLLBACK", nullptr, nullptr, nullptr);
    throw;
  }
}

bool DeviceDBManager::HasAccount(const std::string& device) {
  if (device.empty()) return false;
  std::lock_guard<std::recursive_mutex> lock(db_mutex_);
  Statement read(db_, "SELECT 1 FROM account_devices WHERE device=?1");
  read.Bind(1, device);
  return read.Row();
}

std::vector<std::pair<std::string, std::string>> DeviceDBManager::SessionPeers(
    const std::string& user, const std::string& device) {
  std::lock_guard<std::recursive_mutex> lock(db_mutex_);
  Statement read(db_, "SELECT transmission_id,guest_id FROM remote_control_sessions "
                      "WHERE normalized_host_id=?2 AND host_id=?1 UNION ALL "
                      "SELECT transmission_id,host_id FROM remote_control_sessions "
                      "WHERE normalized_guest_id=?2 AND guest_id=?1");
  read.Bind(1, user);
  read.Bind(2, device);
  std::vector<std::pair<std::string, std::string>> peers;
  while (read.Row()) peers.emplace_back(read.Text(0), read.Text(1));
  return peers;
}

bool DeviceDBManager::SameAccount(const std::string& source, const std::string& target) {
  if (source.empty() || target.empty() || source == target) return false;
  std::lock_guard<std::recursive_mutex> lock(db_mutex_);
  Statement read(db_, "SELECT 1 FROM account_devices a JOIN account_devices b ON a.owner=b.owner "
                      "WHERE a.device=?1 AND b.device=?2");
  read.Bind(1, source); read.Bind(2, target);
  return read.Row();
}
