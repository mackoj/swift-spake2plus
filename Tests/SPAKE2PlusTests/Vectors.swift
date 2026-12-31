import SPAKE2Plus
import Testing

struct Vector: Sendable, CustomTestStringConvertible {
    let name: String
    let context: String
    let keySchedule: SPAKE2Plus.KeySchedule
    let w0, w1, l, x, y, shareP, shareV, confirmP, confirmV, shared: String

    var testDescription: String { name }
}

/// RFC 9383, appendix C (P256-SHA256-HKDF-SHA256-HMAC-SHA256), and the first P-256 vector of draft-01, as carried by
/// connectedhomeip's `SPAKE2P_RFC_test_vectors.h`.
let vectors = [
    Vector(
        name: "RFC 9383", context: "SPAKE2+-P256-SHA256-HKDF-SHA256-HMAC-SHA256 Test Vectors",
        keySchedule: .rfc9383,
        w0: "bb8e1bbcf3c48f62c08db243652ae55d3e5586053fca77102994f23ad95491b3",
        w1: "7e945f34d78785b8a3ef44d0df5a1a97d6b3b460409a345ca7830387a74b1dba",
        l: "04eb7c9db3d9a9eb1f8adab81b5794c1f13ae3e225efbe91ea487425854c7fc00f00bfedcbd09b24"
            + "00142d40a14f2064ef31dfaa903b91d1faea7093d835966efd",
        x: "d1232c8e8693d02368976c174e2088851b8365d0d79a9eee709c6a05a2fad539",
        y: "717a72348a182085109c8d3917d6c43d59b224dc6a7fc4f0483232fa6516d8b3",
        shareP: "04ef3bd051bf78a2234ec0df197f7828060fe9856503579bb1733009042c15c0c1de127727f418b5"
            + "966afadfdd95a6e4591d171056b333dab97a79c7193e341727",
        shareV: "04c0f65da0d11927bdf5d560c69e1d7d939a05b0e88291887d679fcadea75810fb5cc1ca7494db39"
            + "e82ff2f50665255d76173e09986ab46742c798a9a68437b048",
        confirmP: "926cc713504b9b4d76c9162ded04b5493e89109f6d89462cd33adc46fda27527",
        confirmV: "9747bcc4f8fe9f63defee53ac9b07876d907d55047e6ff2def2e7529089d3e68",
        shared: "0c5f8ccd1413423a54f6c1fb26ff01534a87f893779c6e68666d772bfd91f3e7"),
    Vector(
        name: "draft-01", context: "SPAKE2+-P256-SHA256-HKDF draft-01",
        keySchedule: .draft01,
        w0: "e6887cf9bdfb7579c69bf47928a84514b5e355ac034863f7ffaf4390e67d798c",
        w1: "24b5ae4abda868ec9336ffc3b78ee31c5755bef1759227ef5372ca139b94e512",
        l: "0495645cfb74df6e58f9748bb83a86620bab7c82e107f57d6870da8cbcb2ff9f7063a14b6402c62f"
            + "99afcb9706a4d1a143273259fe76f1c605a3639745a92154b9",
        x: "8b0f3f383905cf3a3bb955ef8fb62e24849dd349a05ca79aafb18041d30cbdb6",
        y: "2e0895b0e763d6d5a9564433e64ac3cac74ff897f6c3445247ba1bab40082a91",
        shareP: "04af09987a593d3bac8694b123839422c3cc87e37d6b41c1d630f000dd64980e537ae704bcede04e"
            + "a3bec9b7475b32fa2ca3b684be14d11645e38ea6609eb39e7e",
        shareV: "04417592620aebf9fd203616bbb9f121b730c258b286f890c5f19fea833a9c900cbe9057bc549a3e"
            + "19975be9927f0e7614f08d1f0a108eede5fd7eb5624584a4f4",
        confirmP: "d4376f2da9c72226dd151b77c2919071155fc22a2068d90b5faa6c78c11e77dd",
        confirmV: "0660a680663e8c5695956fb22dff298b1d07a526cf3cc591adfecd1f6ef6e02e",
        shared: "801db297654816eb4f02868129b9dc89"),
]
