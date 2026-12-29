#pragma once

#include <cstddef>
#include <string>

namespace alterror {

void start_runtime();
void enqueue_script(std::string source, std::string chunk_name = "@alterror");
void enqueue_teleport_script(std::string source);
void clear_teleport_queue();
bool is_attached();
void record_live_log(const char* text, size_t len) noexcept;
void set_last_api_breadcrumb(const char* name) noexcept;

} // namespace alterror
