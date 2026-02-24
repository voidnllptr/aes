#include "Aes.h"

// Конструктор принимает 16-байтовый ключ и режим (true для дешифрования, false для шифрования).
// Генерирует раундовые ключи и настраивает класс для работы в указанном режиме.
AES::AES(const std::array<byte_t, 16>& key) : state{ 0 }, round_keys(11), is_decrypt(is_decrypt) {
    set_key(key);
}

// Следующие функции реализуют умножение в конечном поле GF(2^8) с неприводимым полиномом m(x) = x^8 + x^4 + x^3 + x + 1 (0x11B в hex). 
// В алгоритме AES они используются на этапе MixColumns для перемешивания данных.

byte_t AES::mul2(byte_t x) {
    byte_t result = (x << 1) ^ (((x >> 7) & 1) * 0x1B);
    return result;
}

byte_t AES::mul3(byte_t x) {
    return mul2(x) ^ x;
}

byte_t AES::mul9(byte_t x) {
    byte_t x2 = mul2(x);
    byte_t x4 = mul2(x2);
    byte_t x8 = mul2(x4);
    return x8 ^ x;
}

byte_t AES::mul11(byte_t x) {
    byte_t x2 = mul2(x);
    byte_t x4 = mul2(x2);
    byte_t x8 = mul2(x4);
    byte_t x10 = x8 ^ x2;
    return x10 ^ x;
}

byte_t AES::mul13(byte_t x) {
    byte_t x2 = mul2(x);
    byte_t x4 = mul2(x2);
    byte_t x8 = mul2(x4);
    byte_t x12 = x8 ^ x4;
    return x12 ^ x;
}

byte_t AES::mul14(byte_t x) {
    byte_t x2 = mul2(x);
    byte_t x4 = mul2(x2);
    byte_t x8 = mul2(x4);
    byte_t x12 = x8 ^ x4;
    return x12 ^ x2;
}

// Устанавливает основной ключ и генерирует все раундовые ключи в зависимости от указанного режима..\
// Вызывается один раз при создании объекта AES.
void AES::set_key(const std::array<byte_t, 16>& key) {
   
    // Выделяется память под 11 ключей (176 байт).
    // Первый ключ становится исходным ключом.
    // Далее на его основе генерируются раундовые ключи.

    round_keys.resize(11);
    round_keys[0] = key;
    key_expansion(key);
}

// Расширяет 128-битный ключ до 176 байт (11 x 16 байт) для всех раундов AES-128.
// Алгоритм создает 44 слова по 4 байта, группируя их в 11 раундовых ключей.
void AES::key_expansion(const std::array<byte_t, 16>& key) {

    std::array<byte_t, 176> expanded;
    std::copy(key.begin(), key.end(), expanded.begin());

    int bytes_generated = 16;
    int rcon_iter = 1; 
    std::array<byte_t, 4> temp;

    // Генерация оставшихся 160 байтов (10 раундов x 16 байт).
    while (bytes_generated < 176) {
        // Берется последнее слово (4 байта) из предыдущего шага.
        for (int i = 0; i < 4; i++)
            temp[i] = expanded[bytes_generated - 4 + i];

        // К каждому новому слову раундового ключа применяется трансформация:
        if (bytes_generated % 16 == 0) {

            // RotWord: циклический сдвиг влево.
            byte_t t = temp[0];
            temp[0] = temp[1];
            temp[1] = temp[2];
            temp[2] = temp[3];
            temp[3] = t;

            // SubWord: подстановка через S-box для каждого байта.
            for (int i = 0; i < 4; i++)
                temp[i] = sbox(temp[i]);

            // XOR первого байта с Rcon[i] для нелинейности.
            temp[0] ^= (byte_t)RCON[rcon_iter++];
        }

        // XOR с соответствующим словом из предыдущего раунда.
        for (int i = 0; i < 4; i++) {
            expanded[bytes_generated] = expanded[bytes_generated - 16] ^ temp[i];
            bytes_generated++;
        }
    }

    // Линейный массив 176 байт разбивается на 11 раундовых ключей по 16 байт.
    for (int round = 0; round < 11; ++round)
        for (int i = 0; i < 16; ++i)
            round_keys[round][i] = expanded[round * 16 + i];
}

// Замена каждого байта состояния на значение из S-box таблицы (нелинейная подстановка).
void AES::sub_bytes() {
    for (int i = 0; i < 16; ++i) {
        state[i] = sbox(state[i]);
    }
}

// Обратная замена байтов для дешифрования.
void AES::inv_sub_bytes() {
    for (int i = 0; i < 16; ++i) {
        state[i] = inv_sbox(state[i]);
    }
}

// Циклический сдвиг строк матрицы состояния: 0, 1, 2, 3 байта влево.
void AES::shift_rows() {
    std::array<byte_t, 16> t = state;

    state[0] = t[0];   state[4] = t[4];   state[8] = t[8];   state[12] = t[12];
    state[1] = t[5];   state[5] = t[9];   state[9] = t[13];  state[13] = t[1];
    state[2] = t[10];  state[6] = t[14];  state[10] = t[2];   state[14] = t[6];
    state[3] = t[15];  state[7] = t[3];   state[11] = t[7];   state[15] = t[11];
}

// Обратный сдвиг строк: 0, 1, 2, 3 байта вправо для режима дешифрования.
void AES::inv_shift_rows() {
    std::array<byte_t, 16> t = state;

    state[0] = t[0];   state[4] = t[4];   state[8] = t[8];   state[12] = t[12];
    state[1] = t[13];  state[5] = t[1];   state[9] = t[5];   state[13] = t[9];
    state[2] = t[10];  state[6] = t[14];  state[10] = t[2];   state[14] = t[6];
    state[3] = t[7];   state[7] = t[11];  state[11] = t[15];  state[15] = t[3];
}

// Умножение каждого столбца состояния на фиксированную матрицу в GF(2^8).
void AES::mix_columns() {
    std::array<byte_t, 16> temp = state;

    for (int col = 0; col < 4; ++col) {
        int idx = col * 4;

        state[idx + 0] = mul2(temp[idx + 0]) ^ mul3(temp[idx + 1]) ^ temp[idx + 2] ^ temp[idx + 3];
        state[idx + 1] = temp[idx + 0] ^ mul2(temp[idx + 1]) ^ mul3(temp[idx + 2]) ^ temp[idx + 3];
        state[idx + 2] = temp[idx + 0] ^ temp[idx + 1] ^ mul2(temp[idx + 2]) ^ mul3(temp[idx + 3]);
        state[idx + 3] = mul3(temp[idx + 0]) ^ temp[idx + 1] ^ temp[idx + 2] ^ mul2(temp[idx + 3]);
    }
}

// Обратное умножение столбцов на матрицу для дешифрования.
void AES::inv_mix_columns() {
    std::array<byte_t, 16> temp = state;

    for (int col = 0; col < 4; ++col) {
        int idx = col * 4;

        state[idx + 0] = mul14(temp[idx + 0]) ^ mul11(temp[idx + 1]) ^ mul13(temp[idx + 2]) ^ mul9(temp[idx + 3]);
        state[idx + 1] = mul9(temp[idx + 0]) ^ mul14(temp[idx + 1]) ^ mul11(temp[idx + 2]) ^ mul13(temp[idx + 3]);
        state[idx + 2] = mul13(temp[idx + 0]) ^ mul9(temp[idx + 1]) ^ mul14(temp[idx + 2]) ^ mul11(temp[idx + 3]);
        state[idx + 3] = mul11(temp[idx + 0]) ^ mul13(temp[idx + 1]) ^ mul9(temp[idx + 2]) ^ mul14(temp[idx + 3]);
    }
}

// Побитовое сложение по модулю 2 текущего состояния с раундовым ключом.
void AES::add_round_key(int round) {
    const std::array<byte_t, 16>& round_key = round_keys[round];

    for (int i = 0; i < 16; ++i) {
        state[i] ^= round_key[i];
    }
}

// Режим шифрования.
void AES::encrypt(const std::array<byte_t, 16>& plaintext, std::array<byte_t, 16>& ciphertext) {
    // Открытый текст копируется в состояние.
    state = plaintext;

    // На начальном раунде выполняется только этап подмешивания раундового ключа к данным.
    add_round_key(0);

    // На следующих девяти раундах выполняются все четыре этапа.
    for (int round = 1; round < 10; ++round) {
        sub_bytes();
        shift_rows();
        mix_columns();
        add_round_key(round);
    }

    // На последнем раунде происходят все этапы кроме обеспечения диффузии.
    sub_bytes();
    shift_rows();
    add_round_key(10);

    // Зашифрованный текст копируется в состояние.
    ciphertext = state;
}

// Режим дешифрования.
void AES::decrypt(const std::array<byte_t, 16>& ciphertext, std::array<byte_t, 16>& plaintext) {
    state = ciphertext;

    // На начальном раунде выполняется только этап подмешивания раундового ключа к данным с последним ключом.
    add_round_key(10);

    // На следующих девяти раундах выполняются все четыре этапа. Происходит обратный цикл операций.
    for (int round = 9; round >= 1; --round) {
        inv_shift_rows();
        inv_sub_bytes();
        add_round_key(round);
        inv_mix_columns();
    }

    // На последнем раунде происходят все этапы кроме обеспечения диффузии.
    inv_shift_rows();
    inv_sub_bytes();
    add_round_key(0);

    // Дешифрованный текст копируется в состояние.
    plaintext = state;
}