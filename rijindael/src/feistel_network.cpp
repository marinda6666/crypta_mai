#include "feistel_network.h"
#include "bit_utils.h"
#include <stdexcept>

std::vector<uint8_t> FeistelNetwork::xor_blocks(const std::vector<uint8_t>& a,
                                                 const std::vector<uint8_t>& b) {
    size_t size = std::min(a.size(), b.size());
    std::vector<uint8_t> result(size);
    for (size_t i = 0; i < size; ++i) {
        result[i] = a[i] ^ b[i];
    }
    return result;
}

FeistelNetwork::FeistelNetwork(std::shared_ptr<IKeySchedule> key_schedule,
                               std::shared_ptr<IRoundFunction> round_function)
    : key_schedule_(key_schedule), round_function_(round_function) {
    rounds_ = key_schedule_->get_rounds_count();
    block_size_ = round_function_->get_block_size() * 2;
}

void FeistelNetwork::set_key(const std::vector<uint8_t>& master_key) {
    round_keys_ = key_schedule_->generate_round_keys(master_key);
}

std::vector<uint8_t> FeistelNetwork::encrypt_block(const std::vector<uint8_t>& block) {
    if (static_cast<int>(block.size()) != block_size_) {
        throw std::runtime_error("Wrong block size");
    }

    int half = block_size_ / 2;
    std::vector<uint8_t> left(block.begin(), block.begin() + half);
    std::vector<uint8_t> right(block.begin() + half, block.end());

    for (int r = 0; r < rounds_; ++r) {
        auto f = round_function_->transform(right, round_keys_[r]);  // f(right)
        auto tmp = left;
        left = right;
        right = xor_blocks(tmp, f);
    }

    // CRITICAL FIX: Swap halves after even number of rounds (DES standard)
    std::swap(left, right);

    std::vector<uint8_t> res;
    res.insert(res.end(), left.begin(), left.end());
    res.insert(res.end(), right.begin(), right.end());
    return res;
}

std::vector<uint8_t> FeistelNetwork::decrypt_block(const std::vector<uint8_t>& block) {
    if (static_cast<int>(block.size()) != block_size_) {
        throw std::runtime_error("Wrong block size");
    }

    int half = block_size_ / 2;
    std::vector<uint8_t> left(block.begin(), block.begin() + half);
    std::vector<uint8_t> right(block.begin() + half, block.end());

    for (int r = rounds_ - 1; r >= 0; --r) {
        auto f = round_function_->transform(right, round_keys_[r]); // Применяем к right
        auto tmp = left;
        left = right;
        right = xor_blocks(tmp, f);
    }

    std::swap(left, right);
    std::vector<uint8_t> res;
    res.insert(res.end(), left.begin(), left.end());
    res.insert(res.end(), right.begin(), right.end());
    return res;
}

int FeistelNetwork::get_block_size() const {
    return block_size_;
}
