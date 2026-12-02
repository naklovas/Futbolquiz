using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.Filters;
using Microsoft.AspNetCore.Mvc.ViewFeatures;

namespace ITInventory.Web.Common;

/// <summary>
/// Antiforgery dogrulamasi basarisiz oldugunda BOS BIR 400 yerine giris
/// ekranina yonlendirir.
///
/// NEDEN:
/// Kullanici bir formu acik birakip oturumu dolduktan sonra kaydetmeye
/// calistiginda token artik gecerli degil. ASP.NET Core bu durumda govdesi
/// bos bir 400 donuyor; tarayici bembeyaz bir sayfa gosteriyor, kullanici da
/// "tikliyorum hicbir sey olmuyor" diyor. Sahadan gelen bulgu tam olarak
/// buydu. Hata aslinda dogru -- anlatilmasi eksikti.
///
/// NEDEN MIDDLEWARE DEGIL:
/// ValidateAntiForgeryToken filtresi disari bir istisna ATMIYOR; istegi
/// AntiforgeryValidationFailedResult ile kisa devre yapiyor. Dolayisiyla
/// try/catch koyan bir middleware bunu hic gormez. Dogru yer, sonucu
/// degistirebilen bir sonuc filtresidir.
///
/// IAlwaysRunResultFilter: kisa devre yapilmis isteklerde de calisir,
/// siradan IResultFilter calismaz.
/// </summary>
public class AntiforgeryRedirectFilter : IAlwaysRunResultFilter
{
    public void OnResultExecuting(ResultExecutingContext context)
    {
        if (context.Result is not AntiforgeryValidationFailedResult) return;

        // Oturum cerezi hala gecerliyken yalnizca token eskimis olabilir;
        // iki durumda da yapilacak sey ayni: tekrar giris. Mesaji "sona erdi"
        // diye yaziyoruz cunku kullanici acisindan farki yok.
        context.Result = new RedirectToActionResult("Login", "Account", new { expired = true });
    }

    public void OnResultExecuted(ResultExecutedContext context)
    {
    }
}
