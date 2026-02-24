#include "Aes.h"

#ifdef _WIN32
#include <windows.h>
#include <shellapi.h>
#include <commdlg.h> 
#endif

int main() {
#ifdef _WIN32
    system("chcp 1251");
    system("cls");
#else
    system("clear");
#endif

    while (true) {
        int mode;
        do {
            std::cout << "Выберите режим:\n1 - Шифрование\n2 - Дешифрование\n> ";
            std::cin >> mode;
            if (std::cin.fail() || (mode != 1 && mode != 2)) {
                std::cin.clear();
                std::cin.ignore(10000, '\n');
                std::cout << "Введите 1 или 2.\n\n";
#ifdef _WIN32
                system("pause");
                system("cls");
#else
                std::cout << "Нажмите Enter для продолжения...";
                std::cin.get();
                system("clear");
#endif
            }
        } while (mode != 1 && mode != 2);

        std::string filename;

#ifdef _WIN32
        OPENFILENAMEA ofn = { 0 };
        char szFile[260] = { 0 };

        ofn.lStructSize = sizeof(OPENFILENAMEA);
        ofn.hwndOwner = NULL;
        ofn.lpstrFile = szFile;
        ofn.nMaxFile = sizeof(szFile);
        ofn.lpstrFilter = "Все файлы\0*.*\0";
        ofn.nFilterIndex = 1;
        ofn.lpstrFileTitle = NULL;
        ofn.nMaxFileTitle = 0;
        ofn.lpstrInitialDir = NULL;
        ofn.Flags = OFN_PATHMUSTEXIST | OFN_FILEMUSTEXIST;

        std::cout << "Выберите файл для обработки...\n";

        if (GetOpenFileNameA(&ofn)) {
            filename = szFile;
            std::cout << "Выбран файл: " << filename << "\n";
        }
        else {
            std::cout << "Ошибка открытия файла.\n";
            continue;
        }
#else
        do {
            std::cout << "Введите путь к файлу: ";
            std::cin.ignore();
            std::getline(std::cin, filename);

            std::ifstream file(filename, std::ios::binary);
            if (!file.is_open()) {
                std::cout << "Ошибка открытия файла.\n";
            }
            file.close();
        } while (!std::ifstream(filename, std::ios::binary).is_open());
#endif

        std::array<byte_t, 16> key = { 0 };
        key[0] = 0x2b; key[1] = 0x7e; key[2] = 0x15; key[3] = 0x16;
        key[4] = 0x28; key[5] = 0xae; key[6] = 0xd2; key[7] = 0xa6;
        key[8] = 0xab; key[9] = 0xf7; key[10] = 0x15; key[11] = 0x88;
        key[12] = 0x09; key[13] = 0xcf; key[14] = 0x4f; key[15] = 0x3c;

        AES aes(key);

        std::ifstream in_file(filename, std::ios::binary | std::ios::ate);
        if (!in_file.is_open()) {
            std::cout << "Ошибка открытия файла.\n";
            continue;
        }

        std::ofstream out_file(filename + (mode == 1 ? ".enc" : ".dec"), std::ios::binary);
        if (!out_file.is_open()) {
            std::cout << "Ошибка создания выходного файла.\n";
            in_file.close();
            continue;
        }

        std::streamsize size = in_file.tellg();
        in_file.seekg(0, std::ios::beg);

        std::streamsize num_blocks = (size + 15) / 16;

        for (std::streamsize i = 0; i < num_blocks; i++) {
            std::array<byte_t, 16> block;
            in_file.read(reinterpret_cast<char*>(block.data()), 16);

            std::array<byte_t, 16> output;
            std::streamsize bytes_to_write = 16;

            // PKCS#7: Cryptographic Message Syntax.
            // Этот стандарт дополнения для блочных шифров, обеспечивающий адаптацию текста до полной длины блока (16 байт в случае AES), чтобы алгоритм мог его зашифровать.
            if (mode == 1) {
                if (i == num_blocks - 1 && size % 16 != 0) {
                    byte_t pad_len = 16 - (size % 16);
                    std::fill(block.begin() + (size % 16), block.end(), pad_len);
                }
                aes.encrypt(block, output);
                out_file.write(reinterpret_cast<char*>(output.data()), 16);
            }
            else {
                aes.decrypt(block, output);

                if (i == num_blocks - 1) {
                    byte_t pad_len = output[15];
                    if (pad_len >= 1 && pad_len <= 16) {
                        bytes_to_write = 16 - pad_len;
                    }
                }
                out_file.write(reinterpret_cast<char*>(output.data()), bytes_to_write);
            }
        }

        std::string out_filename = filename + (mode == 1 ? ".enc" : ".dec");

        in_file.close();
        out_file.close();
        std::cout << "Готово. Файл: " << out_filename << "\n\n";

#ifdef _WIN32
        ShellExecuteA(NULL, "open", out_filename.c_str(), NULL, NULL, SW_SHOWNORMAL);
        system("pause");
        system("cls");
#else
        std::string command = "xdg-open \"" + out_filename + "\" 2>/dev/null || open \"" + out_filename + "\"";
        system(command.c_str());
        std::cout << "Нажмите Enter для продолжения...";
        std::cin.get();
        system("clear");
#endif
    }

    return 0;
}
