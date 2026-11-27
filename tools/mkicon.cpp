// Generates diskmon.ico (hard disk icon, multiple sizes, 32-bit with alpha).
// Usage: mkicon <output.ico>
#include <algorithm>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <vector>

struct RGBA { float r, g, b, a; };

static RGBA Hex(uint32_t c, float a = 1.f) {
    return {((c >> 16) & 255) / 255.f, ((c >> 8) & 255) / 255.f, (c & 255) / 255.f, a};
}
static RGBA Mix(RGBA a, RGBA b, float t) {
    t = std::clamp(t, 0.f, 1.f);
    return {a.r + (b.r - a.r) * t, a.g + (b.g - a.g) * t, a.b + (b.b - a.b) * t, a.a + (b.a - a.a) * t};
}
static RGBA Over(RGBA dst, RGBA src) {
    float a = src.a + dst.a * (1 - src.a);
    if (a <= 0) return {0, 0, 0, 0};
    auto ch = [&](float s, float d) { return (s * src.a + d * dst.a * (1 - src.a)) / a; };
    return {ch(src.r, dst.r), ch(src.g, dst.g), ch(src.b, dst.b), a};
}
static bool InRoundRect(float x, float y, float x0, float y0, float x1, float y1, float r) {
    float cx = (x0 + x1) / 2, cy = (y0 + y1) / 2, hw = (x1 - x0) / 2, hh = (y1 - y0) / 2;
    if (std::fabs(x - cx) > hw || std::fabs(y - cy) > hh) return false;
    float dx = std::max(std::fabs(x - cx) - (hw - r), 0.f), dy = std::max(std::fabs(y - cy) - (hh - r), 0.f);
    return dx * dx + dy * dy <= r * r;
}
static float SegDist(float px, float py, float ax, float ay, float bx, float by) {
    float vx = bx - ax, vy = by - ay, wx = px - ax, wy = py - ay;
    float t = std::clamp((wx * vx + wy * vy) / (vx * vx + vy * vy), 0.f, 1.f);
    return std::hypot(px - (ax + t * vx), py - (ay + t * vy));
}

// Hard disk seen from the top: case, platter, hub, read arm, activity LED. Unit coords, y down.
static RGBA Shade(float x, float y) {
    RGBA c = {0, 0, 0, 0};
    if (InRoundRect(x, y, 0.12f, 0.03f, 0.88f, 0.97f, 0.10f)) {
        bool inner = InRoundRect(x, y, 0.15f, 0.06f, 0.85f, 0.94f, 0.075f);
        c = Over(c, inner ? Mix(Hex(0x4d5868), Hex(0x232932), y) : Hex(0x9aa6b5));
    }
    float dx = x - 0.5f, dy = y - 0.41f, d = std::hypot(dx, dy);
    const float R = 0.31f;
    if (d <= R) {
        float t = d / R;
        RGBA p = Mix(Hex(0xf6f8fa), Hex(0x96a0ab), t * t);
        float sheen = std::max(0.f, -(dx + dy) / (R * 1.414f)) * 0.35f;
        p = Mix(p, Hex(0xffffff), sheen);
        if (d > R * 0.94f) p = Hex(0x5f6974);
        c = Over(c, p);
    }
    if (d <= 0.08f) c = Over(c, Hex(0x56606c));
    if (d <= 0.037f) c = Over(c, Hex(0xd8dde3));
    if (SegDist(x, y, 0.74f, 0.80f, 0.56f, 0.50f) <= 0.032f) c = Over(c, Hex(0xe2b24e));
    float pd = std::hypot(x - 0.74f, y - 0.80f);
    if (pd <= 0.068f) c = Over(c, Hex(0x94701f));
    if (pd <= 0.03f) c = Over(c, Hex(0xeacb7a));
    float ld = std::hypot(x - 0.26f, y - 0.87f);
    if (ld <= 0.045f) c = Over(c, Hex(0x3ce463));
    return c;
}

static std::vector<uint8_t> Render(int size) {   // BGRA, top-down
    const int SS = 4;
    std::vector<uint8_t> px(size * size * 4);
    for (int y = 0; y < size; ++y)
        for (int x = 0; x < size; ++x) {
            float r = 0, g = 0, b = 0, a = 0;
            for (int sy = 0; sy < SS; ++sy)
                for (int sx = 0; sx < SS; ++sx) {
                    RGBA c = Shade((x + (sx + 0.5f) / SS) / size, (y + (sy + 0.5f) / SS) / size);
                    r += c.r * c.a; g += c.g * c.a; b += c.b * c.a; a += c.a;
                }
            uint8_t* p = &px[(y * size + x) * 4];
            if (a > 0) {
                p[0] = (uint8_t)std::lround(b / a * 255);
                p[1] = (uint8_t)std::lround(g / a * 255);
                p[2] = (uint8_t)std::lround(r / a * 255);
            }
            p[3] = (uint8_t)std::lround(a / (SS * SS) * 255);
        }
    return px;
}

static void Put16(std::vector<uint8_t>& v, uint16_t x) { v.push_back(x & 255); v.push_back(x >> 8); }
static void Put32(std::vector<uint8_t>& v, uint32_t x) { for (int i = 0; i < 4; ++i) v.push_back((x >> (8 * i)) & 255); }

int main(int argc, char** argv) {
    if (argc < 2) { std::fprintf(stderr, "usage: mkicon out.ico\n"); return 1; }
    const int sizes[] = {16, 20, 24, 32, 40, 48, 64, 256};
    const int n = sizeof(sizes) / sizeof(sizes[0]);
    std::vector<std::vector<uint8_t>> images;
    for (int s : sizes) {
        std::vector<uint8_t> img, px = Render(s);
        Put32(img, 40); Put32(img, s); Put32(img, s * 2); Put16(img, 1); Put16(img, 32);
        Put32(img, 0); Put32(img, s * s * 4); Put32(img, 0); Put32(img, 0); Put32(img, 0); Put32(img, 0);
        for (int y = s - 1; y >= 0; --y) img.insert(img.end(), &px[y * s * 4], &px[y * s * 4] + s * 4);
        int maskRow = ((s + 31) / 32) * 4;
        img.insert(img.end(), (size_t)maskRow * s, 0);
        images.push_back(std::move(img));
    }
    std::vector<uint8_t> out;
    Put16(out, 0); Put16(out, 1); Put16(out, n);
    uint32_t offset = 6 + 16 * n;
    for (int i = 0; i < n; ++i) {
        out.push_back(sizes[i] >= 256 ? 0 : sizes[i]);
        out.push_back(sizes[i] >= 256 ? 0 : sizes[i]);
        out.push_back(0); out.push_back(0);
        Put16(out, 1); Put16(out, 32);
        Put32(out, (uint32_t)images[i].size()); Put32(out, offset);
        offset += (uint32_t)images[i].size();
    }
    for (auto& img : images) out.insert(out.end(), img.begin(), img.end());
    FILE* f = std::fopen(argv[1], "wb");
    if (!f) { std::perror(argv[1]); return 1; }
    std::fwrite(out.data(), 1, out.size(), f);
    std::fclose(f);
    return 0;
}
