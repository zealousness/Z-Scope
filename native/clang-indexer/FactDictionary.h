#pragma once

#include "llvm/ADT/StringMap.h"
#include "llvm/Support/JSON.h"
#include "llvm/Support/raw_ostream.h"
#include <algorithm>
#include <limits>
#include <zlib.h>

namespace zscope_facts {
using llvm::json::Array;
using llvm::json::Object;
using llvm::json::Value;

inline constexpr const char *Protocol = "zscope.clang-facts.v3";

class GzipOutput final : public llvm::raw_ostream {
  gzFile file;
  uint64_t position = 0;
  bool failed = false;

  void write_impl(const char *data, size_t size) override {
    while (size && !failed) {
      auto chunk = static_cast<unsigned>(
          std::min(size, static_cast<size_t>(std::numeric_limits<int>::max())));
      failed = gzwrite(file, data, chunk) != static_cast<int>(chunk);
      size -= chunk;
      data += chunk;
      position += chunk;
    }
  }
  uint64_t current_pos() const override { return position; }

public:
  explicit GzipOutput(const char *path) : file(gzopen(path, "wb1")) {
    if (file) gzbuffer(file, 65536);
  }
  bool opened() const { return file != nullptr; }
  bool finish() {
    if (!file) return false;
    flush();
    int status = gzclose(file);
    file = nullptr;
    return !failed && status == Z_OK;
  }
  ~GzipOutput() override {
    if (file) finish();
  }
};

class FactDictionary {
  // LLVM's compact JSON serializer orders object keys. The entire encoded
  // value is the key, including every field and every ordered array element.
  class Table {
    llvm::StringMap<int64_t> ids;
    Array pending;

  public:
    int64_t intern(Value value) {
      std::string key;
      llvm::raw_string_ostream stream(key);
      stream << value;
      auto result = ids.try_emplace(key, ids.size());
      if (result.second) pending.push_back(std::move(value));
      return result.first->second;
    }
    bool hasPending() const { return !pending.empty(); }
    Array take() {
      Array result = std::move(pending);
      pending = Array{};
      return result;
    }
  };

  Table files, layouts, targets;

  void encode(Value &value) {
    if (auto *array = value.getAsArray()) {
      for (auto &element : *array) encode(element);
      return;
    }
    auto *object = value.getAsObject();
    if (!object) return;
    for (auto &entry : *object) encode(entry.second);
    if (auto path = object->getString("file")) {
      auto id = files.intern(path->str());
      object->erase("file");
      (*object)["f"] = id;
    }
    if (auto *records = object->getObject("record_layouts")) {
      Object refs;
      for (auto &entry : *records)
        refs[entry.first] = layouts.intern(
            Object{{"usr", entry.first.str()}, {"layout", std::move(entry.second)}});
      object->erase("record_layouts");
      (*object)["record_layout_refs"] = std::move(refs);
    }
    for (const char *field : {"target", "callee", "callable"}) {
      if (auto *target = object->get(field)) {
        auto *body = target->getAsObject();
        if (body && !body->empty())
          *target = Object{{"target_ref", targets.intern(std::move(*target))}};
      }
    }
  }

public:
  static void encodeFunctionValues(Object &row) {
    auto *events = row.getArray("events");
    if (!events) return;
    Table values;
    auto encodeValue = [&](Value &value) {
      auto *object = value.getAsObject();
      if (object && !object->empty()) value = values.intern(std::move(value));
    };
    for (auto &event : *events) {
      auto *object = event.getAsObject();
      if (!object) continue;
      if (auto *value = object->get("object")) encodeValue(*value);
      for (const char *field : {"defs", "uses", "argument_objects"})
        if (auto *items = object->getArray(field))
          for (auto &value : *items) encodeValue(value);
      if (auto *items = object->getArray("argument_uses"))
        for (auto &item : *items)
          if (auto *values = item.getAsArray())
            for (auto &value : *values) encodeValue(value);
    }
    row["value_table"] = values.take();
  }

  void emit(llvm::raw_ostream &output, Object row) {
    Value value(std::move(row));
    encode(value);
    if (files.hasPending() || layouts.hasPending() || targets.hasPending()) {
      output << Value(Object{{"kind", "dictionary"}, {"files", files.take()},
                              {"record_layouts", layouts.take()}, {"targets", targets.take()}})
             << '\n';
    }
    output << value << '\n';
  }
};
} // namespace zscope_facts
