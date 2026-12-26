#pragma once

#include <string>

namespace alterror {

void start_runtime();
void enqueue_script(std::string source, std::string chunk_name = "@alterror");
void enqueue_teleport_script(std::string source);
void clear_teleport_queue();
bool is_attached();

} // namespace alterror
