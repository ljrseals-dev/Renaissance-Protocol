// Cross-runtime Shamir exchange harness; test-only executable.
#include <algorithm>
#include <cstdint>
#include <fstream>
#include <iostream>
#include <stdexcept>
#include <string>
#include <vector>

namespace renaissance {
std::vector<std::string> interop_test_split(const std::string&, std::uint32_t, std::uint32_t);
std::string interop_test_combine(const std::vector<std::string>&, std::uint32_t);
}

namespace {
std::vector<std::string> read_lines(const std::string& path) {
    std::ifstream input(path);
    if (!input) throw std::runtime_error("cannot open " + path);
    std::vector<std::string> lines;
    std::string line;
    while (std::getline(input, line)) if (!line.empty()) lines.push_back(line);
    return lines;
}
void write_lines(const std::string& path, const std::vector<std::string>& lines) {
    std::ofstream output(path, std::ios::trunc);
    if (!output) throw std::runtime_error("cannot write " + path);
    for (const auto& line : lines) output << line << '\n';
    if (!output) throw std::runtime_error("failed writing " + path);
}
std::string read_one(const std::string& path) {
    const auto lines = read_lines(path);
    if (lines.size() != 1) throw std::runtime_error("expected one value in " + path);
    return lines.front();
}
}

int main(int argc, char** argv) {
    try {
        if (argc != 3) throw std::runtime_error("usage: interop-test produce|consume directory");
        const std::string mode = argv[1], dir = argv[2];
        if (mode == "produce") {
            const std::string expected =
                "000102030405060708090a0b0c0d0e0f"
                "101112131415161718191a1b1c1d1e1f";
            const auto shares = renaissance::interop_test_split(expected, 3, 5);
            write_lines(dir + "/native-shares.txt", shares);
            write_lines(dir + "/native-secret.txt", {expected});
            std::cout << "native runtime emitted five randomized 3-of-5 shares\n";
            return 0;
        }
        if (mode == "consume") {
            const auto expected = read_one(dir + "/javascript-secret.txt");
            const auto shares = read_lines(dir + "/javascript-shares.txt");
            if (shares.size() != 5) throw std::runtime_error("expected five JavaScript shares");
            int combinations = 0;
            for (std::size_t a = 0; a < 5; ++a)
                for (std::size_t b = a + 1; b < 5; ++b)
                    for (std::size_t c = b + 1; c < 5; ++c) {
                        const std::vector<std::string> subset{shares[a], shares[b], shares[c]};
                        if (renaissance::interop_test_combine(subset, 3) != expected)
                            throw std::runtime_error("native recovery disagreed with JavaScript secret");
                        ++combinations;
                    }
            if (combinations != 10) throw std::runtime_error("not all 3-of-5 subsets were tested");
            std::cout << "native runtime recovered JavaScript-generated shares ("
                      << combinations << " subsets)\n";
            return 0;
        }
        throw std::runtime_error("unknown mode");
    } catch (const std::exception& error) {
        std::cerr << "interop failure: " << error.what() << '\n';
        return 1;
    }
}
