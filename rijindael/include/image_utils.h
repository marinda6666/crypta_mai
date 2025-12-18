#pragma once

#include <vector>
#include <string>
#include <fstream>
#include <stdexcept>
#include <cstdint>
#include <iostream>
#include <iomanip>

std::vector<uint8_t> read_image(const std::string& image_path) {
    std::ifstream file(image_path, std::ios::binary | std::ios::ate);
    
    if (!file.is_open()) {
        throw std::runtime_error("Cannot open image file: " + image_path);
    }
    
    std::streamsize size = file.tellg();
    
    if (size == 0) {
        throw std::runtime_error("Image file is empty: " + image_path);
    }
    
    file.seekg(0, std::ios::beg);
    
    std::vector<uint8_t> buffer(size);
    if (!file.read(reinterpret_cast<char*>(buffer.data()), size)) {
        throw std::runtime_error("Failed to read image file: " + image_path);
    }
    
    return buffer;
}


void save_image(const std::string& image_path, const std::vector<uint8_t>& data) {
    std::ofstream file(image_path, std::ios::binary);
    
    if (!file.is_open()) {
        throw std::runtime_error("Cannot open file for writing: " + image_path);
    }
    
    if (!file.write(reinterpret_cast<const char*>(data.data()), data.size())) {
        throw std::runtime_error("Failed to write image file: " + image_path);
    }
    
    file.close();
}

void print_image_stats(const std::vector<uint8_t>& data, const std::string& label = "") {
    std::cout << label << " size: " << data.size() << " bytes";
    
    if (data.size() > 0) {
        std::cout << " | First 16 bytes (hex): ";
        for (size_t i = 0; i < std::min(size_t(16), data.size()); ++i) {
            std::cout << std::hex << std::setw(2) << std::setfill('0')
                      << static_cast<int>(data[i]) << " ";
        }
        std::cout << std::dec;
    }
    std::cout << std::endl;
}
